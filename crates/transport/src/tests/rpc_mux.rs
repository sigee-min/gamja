use super::mtls_pair;
use crate::{
    ControllerHttpResponse, MultiplexServices, ObjectClient, ObjectServices, ServerConfig,
    rpc::{
        RpcClient, RpcRequestBody,
        frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, RequestHead, ResponseHead,
            STREAM_CHUNK_BYTES, opcode,
        },
        qos::QosScheduler,
        tcp_mux::{MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS},
    },
    start_multiplex, start_multiplex_tls, wire,
};
use contracts::ObjectService;
use hyper::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use model::{DatasetId, ObjectCondition, Result};
use pki::PeerRole;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[test]
fn tcp_mux_mtls_streaming_integrity_with_udp_occupied() -> Result<()> {
    let p = mtls_pair("gjrpc01-test", PeerRole::Agent, PeerRole::Agent)?;
    let dir = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let listener = crate::PreboundListener::bind_loopback_ephemeral()?;
    let udp = UdpSocket::bind(listener.addr())?;
    udp.set_nonblocking(true)?;
    let mut cfg = ServerConfig::mtls(listener.addr());
    cfg.prebound_listener = Some(listener);
    cfg.request_timeout = Duration::from_secs(5);
    let srv = start_multiplex_tls(
        cfg,
        MultiplexServices::default().with_objects(ObjectServices::single(
            pool.offline_user_objects(),
            NonZeroU64::new(1).unwrap(),
        )),
        &p.srv_cert,
        &p.srv_key,
        &p.ca_pem,
    )?;
    let addr = srv.address();
    let tls = pki::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );
    h.insert(
        contracts::headers::OWNER_EPOCH,
        HeaderValue::from_static("1"),
    );
    h.insert(
        contracts::headers::OBJECT_SCOPE,
        HeaderValue::from_static("user"),
    );
    let client = |tls| {
        RpcClient::with_lanes(
            addr,
            "127.0.0.1".into(),
            Some(tls),
            Duration::from_secs(5),
            1,
        )
    };
    let send = |rpc: &RpcClient| {
        rpc.send(
            wire::OBJECT_ACTIVATION_PATH,
            &h,
            RpcRequestBody::Bytes(&[]),
            Some(0),
        )
    };
    let mut anonymous = tls.clone();
    anonymous.rpc_config = pki::tls::client_tls_ca(&p.ca_pem)?;
    Arc::make_mut(&mut anonymous.rpc_config)
        .alpn_protocols
        .clone_from(&tls.rpc_config.alpn_protocols);
    let rogue = mtls_pair("untrusted", PeerRole::Agent, PeerRole::Agent)?;
    let invalid = pki::tls::client(&p.ca_pem, &rogue.cli_cert, &rogue.cli_key)?;
    for denied in [anonymous, invalid] {
        assert!(send(&client(denied)).is_err());
    }
    let rpc = client(tls);
    assert_eq!(send(&rpc)?.status, 200);
    assert!(rpc.is_connected());
    rpc.close_sessions();
    assert!(!rpc.is_connected());
    assert_eq!(send(&rpc)?.status, 200);

    let oc = ObjectClient::with_tls(
        crate::ClientConfig::mtls(addr),
        1,
        &p.ca_pem,
        &p.cli_cert,
        &p.cli_key,
    )?;
    for (idx, len) in [
        (1u32, 0usize),
        (2, STREAM_CHUNK_BYTES),
        (3, STREAM_CHUNK_BYTES * 4 + 333),
    ] {
        let key = format!("tcp-stream-{idx}");
        let payload: Vec<u8> = (0..len).map(|i| ((i * 13) % 251) as u8).collect();
        let mut reader = payload.as_slice();
        let obj = oc
            .put_object(DatasetId(7), &key, &mut reader, ObjectCondition::Any, &[])?
            .into_info();
        assert_eq!(obj.size, len as u64);

        if len > STREAM_CHUNK_BYTES {
            // A short sink cancels the download while the response still has frames left.
            let mut prefix = [0; 2];
            assert!(
                oc.get_range(&obj, 0, obj.size, &mut prefix.as_mut_slice())
                    .is_err()
            );
            assert_eq!(prefix, payload[..2]);
        }
        let mut dl = vec![];
        oc.get_range(&obj, 0, obj.size, &mut dl)?;
        assert_eq!(dl, payload);
    }
    assert!(
        matches!(udp.recv_from(&mut [0; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    );
    srv.shutdown()
}

#[test]
fn qos_preemption_slow_consumer_isolation_and_stream_caps() -> Result<()> {
    // 1. QoS P0 preempts P1 and P2 wire frames.
    let sched = QosScheduler::new();
    let enc_h = |p: &str| {
        RequestHead {
            path: p.into(),
            declared_len: Some(64),
            headers: vec![],
        }
        .encode()
        .unwrap()
    };
    for i in 1..=5u32 {
        let h2 = enc_h(crate::server::agent::PATH_TELEMETRY);
        sched.push(
            QosTier::P2,
            (
                FrameHeader::new(
                    QosTier::P2,
                    FLAG_FIN,
                    opcode::AGENT_TELEMETRY,
                    i,
                    h2.len() as u32,
                    64,
                )?,
                h2,
            ),
        )?;
    }
    let (h1, h0) = (enc_h("/v1/table/op"), enc_h("/v1/repl/quorum/fence"));
    sched.push(
        QosTier::P1,
        (
            FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::TABLE_OP,
                100,
                h1.len() as u32,
                64,
            )?,
            h1,
        ),
    )?;
    sched.push(
        QosTier::P0,
        (
            FrameHeader::new(
                QosTier::P0,
                FLAG_FIN,
                opcode::QUORUM_FENCE,
                999,
                h0.len() as u32,
                64,
            )?,
            h0,
        ),
    )?;
    let mut order = vec![];
    while let Some((hdr, _)) = sched.try_pop() {
        order.push((hdr.qos, hdr.stream_id));
    }
    assert_eq!(
        order[..3],
        [(QosTier::P0, 999), (QosTier::P1, 100), (QosTier::P2, 1)]
    );

    // 2. Slow streaming consumers never deadlock P0 RPC on multiplexed connection.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let ss = stop.clone();
    let srv = thread::spawn(move || {
        let Ok((mut r, mut w)) = listener.accept().map(|(s, _)| (s.try_clone().unwrap(), s)) else {
            return;
        };
        let send_f = |w: &mut TcpStream, qos, flags, op, sid, body: &[u8]| {
            let hdr = FrameHeader::new(qos, flags, op, sid, body.len() as u32, 1024).unwrap();
            let _ = (w.write_all(&hdr.encode()), w.write_all(body));
        };
        let ok = ResponseHead {
            status: 200,
            headers: vec![],
        }
        .encode()
        .unwrap();
        while !ss.load(Ordering::Acquire) {
            let mut rh = [0u8; HEADER_BYTES];
            if r.read_exact(&mut rh).is_err() {
                break;
            }
            let Ok(hdr) = FrameHeader::decode(&rh) else {
                break;
            };
            let mut p = vec![0u8; hdr.payload_len as usize];
            if !p.is_empty() && r.read_exact(&mut p).is_err() {
                break;
            }
            if hdr.is_credit() || hdr.is_error() {
                continue;
            }
            let Ok((rq, _)) = RequestHead::decode(&p) else {
                break;
            };
            match rq.path.as_str() {
                "/v1/objects/read" => {
                    let mut first = ok.clone();
                    first.extend_from_slice(b"chunk-0");
                    send_f(
                        &mut w,
                        QosTier::P1,
                        FLAG_RESPONSE,
                        hdr.opcode,
                        hdr.stream_id,
                        &first,
                    );
                    for i in 1..=16u8 {
                        send_f(
                            &mut w,
                            QosTier::P1,
                            FLAG_RESPONSE,
                            hdr.opcode,
                            hdr.stream_id,
                            &[i; 128],
                        );
                    }
                }
                "/v1/agent/admin" => send_f(
                    &mut w,
                    QosTier::P0,
                    FLAG_RESPONSE | FLAG_FIN,
                    hdr.opcode,
                    hdr.stream_id,
                    &ok,
                ),
                "/v1/agent/status" => {
                    send_f(
                        &mut w,
                        QosTier::P0,
                        FLAG_RESPONSE | FLAG_FIN,
                        hdr.opcode,
                        hdr.stream_id,
                        &ok,
                    );
                    break;
                }
                _ => {}
            }
        }
    });
    let rpc = RpcClient::new(addr, "localhost".into(), None, Duration::from_secs(3));
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );
    assert_eq!(
        rpc.send(
            "/v1/agent/admin",
            &hdrs,
            RpcRequestBody::Bytes(b""),
            Some(0)
        )?
        .status,
        200
    );
    let held: Vec<_> = (0..4)
        .map(|_| {
            let (r, h) = (rpc.clone(), hdrs.clone());
            thread::spawn(move || {
                r.send("/v1/objects/read", &h, RpcRequestBody::Bytes(b""), Some(0))
                    .unwrap()
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    thread::sleep(Duration::from_millis(150));
    let t0 = std::time::Instant::now();
    assert_eq!(
        rpc.send(
            "/v1/agent/status",
            &hdrs,
            RpcRequestBody::Bytes(b""),
            Some(0)
        )?
        .status,
        200
    );
    assert!(t0.elapsed() < Duration::from_millis(500));
    drop((held, rpc));
    stop.store(true, Ordering::Release);
    let _ = srv.join();

    // 3. Server rejects >MAX_CONCURRENT_STREAMS with 503 and closes on >MAX_DISCARDING_STREAMS flood.
    let token = "0123456789abcdef0123456789abcdef";
    let mut cfg = ServerConfig::loopback(0, token);
    cfg.request_timeout = Duration::from_secs(5);
    let server = start_multiplex(
        cfg,
        MultiplexServices::default().with_controller_api(Arc::new(|_| {
            Box::pin(async { ControllerHttpResponse::json(200, b"{}".to_vec()) })
        })),
    )?;
    let mut s = TcpStream::connect(server.address())?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let ch = RequestHead {
        path: "/v1/ctrl/enroll".into(),
        declared_len: Some(16),
        headers: vec![
            ("content-type".into(), b"application/json".to_vec()),
            (
                "authorization".into(),
                format!("Bearer {token}").into_bytes(),
            ),
        ],
    }
    .encode()?;
    for id in 1..=(MAX_CONCURRENT_STREAMS as u32) {
        s.write_all(
            &FrameHeader::new(
                QosTier::P1,
                0,
                opcode::CUSTOM_PATH,
                id,
                ch.len() as u32,
                1024,
            )?
            .encode(),
        )?;
        s.write_all(&ch)?;
    }
    let excess = MAX_CONCURRENT_STREAMS as u32 + 1;
    s.write_all(
        &FrameHeader::new(
            QosTier::P1,
            FLAG_FIN,
            opcode::CUSTOM_PATH,
            excess,
            ch.len() as u32,
            1024,
        )?
        .encode(),
    )?;
    s.write_all(&ch)?;
    loop {
        let mut rh = [0u8; HEADER_BYTES];
        s.read_exact(&mut rh)?;
        let fh = FrameHeader::decode(&rh)?;
        let mut b = vec![0u8; fh.payload_len as usize];
        if !b.is_empty() {
            s.read_exact(&mut b)?;
        }
        if fh.is_credit() {
            continue;
        }
        let (resp_h, used) = ResponseHead::decode(&b)?;
        assert!(
            fh.stream_id == excess
                && resp_h.status == 503
                && matches!(
                    wire::Decoder::response(&b[used..]),
                    Err(model::Error::ResourceExhausted(_))
                )
        );
        break;
    }
    let mut closed = false;
    for off in 0..=(MAX_DISCARDING_STREAMS as u32 + 16) {
        let fh = FrameHeader::new(
            QosTier::P1,
            0,
            opcode::CUSTOM_PATH,
            excess + 1 + off,
            ch.len() as u32,
            1024,
        )?;
        if s.write_all(&fh.encode()).is_err() || s.write_all(&ch).is_err() {
            closed = true;
            break;
        }
    }
    if !closed {
        let mut rh = [0u8; HEADER_BYTES];
        while s.read_exact(&mut rh).is_ok() {
            let fh = FrameHeader::decode(&rh)?;
            let mut skip = vec![0u8; fh.payload_len as usize];
            if !skip.is_empty() && s.read_exact(&mut skip).is_err() {
                break;
            }
        }
    }
    server.shutdown()
}
