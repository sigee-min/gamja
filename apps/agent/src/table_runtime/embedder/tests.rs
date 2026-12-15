#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
};
use transport::http_client::HostResolver;

fn read_req(s: &mut std::net::TcpStream) -> Option<String> {
    let (mut raw, mut buf, mut end, mut clen) = (Vec::new(), [0u8; 4096], None, 0usize);
    while let Ok(n) = s.read(&mut buf) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if end.is_none()
            && let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            end = Some(p + 4);
            clen = String::from_utf8_lossy(&raw[..p])
                .split("\r\n")
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
        }
        if end.is_some_and(|e| raw.len() >= e + clen) {
            break;
        }
    }
    end.map(|_| String::from_utf8_lossy(&raw).into_owned())
}

pub(super) fn ecfg(url: String, key: Option<&str>, dim: usize) -> EmbeddingProviderSpec {
    EmbeddingProviderSpec {
        provider_id: "http".into(),
        created_at_ms: 0,
        row_etag: String::new(),
        dims: dim,
        max_input_tokens: 8192,
        kind: EmbeddingProviderKind::OpenAiCompatible {
            endpoint_url: url,
            model: "nomic-embed-text".into(),
            credentials: key.map(|_| contracts::auto_rag::SecretRef {
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed".into(),
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
            }),
        },
    }
}

fn reply_json(s: &mut std::net::TcpStream, json: &str, close: bool) {
    let c = if close { "Connection: close\r\n" } else { "" };
    let _ = write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{c}\r\n{json}",
        json.len()
    );
    let _ = s.flush();
}

#[test]
fn openai_embedder_checks_response_size_and_json() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let srv = std::thread::spawn(move || {
        let json = r#"{"data":[{"index":0,"embedding":[0.25,0.75]}]}"#;
        let mut padded = String::with_capacity(MAX_EMBED_RESPONSE_BYTES);
        padded.push_str(json);
        padded.extend(std::iter::repeat_n(
            ' ',
            MAX_EMBED_RESPONSE_BYTES - json.len(),
        ));
        for body in [padded.as_str(), r#"{"data":["#] {
            let (mut stream, _) = listener.accept().unwrap();
            read_req(&mut stream).unwrap();
            reply_json(&mut stream, body, true);
        }
        let (mut stream, _) = listener.accept().unwrap();
        read_req(&mut stream).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_EMBED_RESPONSE_BYTES + 1
        )
        .unwrap();
    });
    let embedder = OpenAiCompatible::from_spec(
        ecfg(format!("http://{addr}/v1/embeddings"), None, 2),
        rt.handle().clone(),
    )?;

    assert_eq!(embedder.embed(&["valid"])?, vec![vec![0.25, 0.75]]);
    let err = embedder.embed(&["malformed"]).unwrap_err();
    assert!(matches!(err, Error::Backend(_)) && err.to_string().contains("invalid embed JSON"));
    assert!(matches!(
        embedder.embed(&["oversized"]),
        Err(Error::ResourceExhausted(_))
    ));
    srv.join().unwrap();
    Ok(())
}

#[test]
fn ssrf_guard_dns_pinning_and_secret_redaction() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let handle = rt.handle().clone();
    assert!(
        OpenAiCompatible::from_spec(
            ecfg(
                "http://169.254.169.254/meta".into(),
                Some("sk-secret-1234"),
                4
            ),
            handle.clone(),
        )
        .is_err()
    );
    let emb = OpenAiCompatible::from_spec(
        ecfg(
            "http://127.0.0.1:8080/v1/embeddings".into(),
            Some("sk-secret-1234"),
            4,
        ),
        handle.clone(),
    )?;
    let dbg = format!("{emb:?}");
    assert!(!dbg.contains("sk-secret-1234") && dbg.contains("[REDACTED]"));
    assert!(
        emb.embed(&["missing resolver"])
            .unwrap_err()
            .to_string()
            .contains("CredentialError")
    );

    let res = |https, lp, ips: Vec<SocketAddr>, h: &str| {
        let r = SsrfSafeResolver::with_static_addrs(lp, ips);
        rt.block_on(r.resolve(h, if https { 443 } else { 80 }, https))
    };
    let ip = |s: &str, p| SocketAddr::new(s.parse().unwrap(), p);
    for (https, lp, ips) in [
        (true, false, vec![ip("127.0.0.1", 443)]),
        (true, false, vec![ip("::1", 443)]),
        (true, false, vec![ip("::ffff:127.0.0.1", 443)]),
        (
            true,
            true,
            vec![ip("93.184.216.34", 443), ip("169.254.169.254", 443)],
        ),
        (true, true, vec![]),
        (false, true, vec![ip("93.184.216.34", 80)]),
    ] {
        assert!(res(https, lp, ips, "evil.example.com").is_err());
    }
    for blocked in [
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "fe80::1",
        "fd00::1",
    ] {
        assert!(res(true, true, vec![ip(blocked, 443)], "rebind.example.com").is_err());
    }
    let pub_ok = vec![ip("93.184.216.34", 443)];
    assert_eq!(
        res(true, false, pub_ok.clone(), "api.openai.com").unwrap(),
        pub_ok
    );

    let l = TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    let srv = std::thread::spawn(move || {
        let (mut st, _) = l.accept().unwrap();
        assert!(
            read_req(&mut st)
                .unwrap()
                .contains("POST /v1/embeddings HTTP/1.1")
        );
        reply_json(
            &mut st,
            r#"{"data":[{"index":0,"embedding":[0.25,0.75]}]}"#,
            true,
        );
    });
    let pinned = OpenAiCompatible::from_spec(
        ecfg(
            format!("http://localhost:{}/v1/embeddings", addr.port()),
            None,
            2,
        ),
        handle,
    )?
    .with_dns_override(vec![addr])?;
    assert_eq!(pinned.embed(&["pinned"])?, vec![vec![0.25, 0.75]]);
    srv.join().unwrap();
    Ok(())
}

#[test]
fn openai_embedder_chunked_keepalive_limits_shape_and_timeout() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let handle = rt.handle().clone();
    let l1 = TcpListener::bind("127.0.0.1:0")?;
    let a1 = l1.local_addr()?;
    let s1 = std::thread::spawn(move || {
        let (mut st, _) = l1.accept().unwrap();
        assert!(
            read_req(&mut st)
                .unwrap()
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-test-9876")
        );
        let j = r#"{"data":[{"index":1,"embedding":[0.0,1.0,0.0,0.0]},{"index":0,"embedding":[1.0,0.0,0.0,0.0]}]}"#;
        let _ = write!(
            st,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{j}\r\n0\r\n\r\n",
            j.len()
        );
        let (mut st2, _) = l1.accept().unwrap();
        let _ = read_req(&mut st2);
        let _ = write!(
            st2,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 27\r\nConnection: close\r\n\r\nupstream error sk-test-9876"
        );
    });
    let emb = OpenAiCompatible::from_spec(
        ecfg(
            format!("http://{a1}/v1/embeddings"),
            Some("sk-test-9876"),
            4,
        ),
        handle.clone(),
    )?
    .with_credentials(
        EmbeddingSecrets::fixture(|_| {
            Ok(transport::id_vault_rpc::ResolvedServiceSecret {
                value: Zeroizing::new(br#"{"api_key":"sk-test-9876"}"#.to_vec()),
            })
        }),
        "bucket",
        contracts::auto_rag::SourceOwner {
            account_id: "team-a".into(),
            dataset: 1,
            revision: 1,
            owner_generation: 2,
        },
    );
    assert_eq!(
        emb.embed(&["a", "b"])?,
        vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]]
    );
    assert!(
        !emb.embed(&["g"])
            .unwrap_err()
            .to_string()
            .contains("sk-test-9876")
    );
    s1.join().unwrap();

    let l2 = TcpListener::bind("127.0.0.1:0")?;
    let a2 = l2.local_addr()?;
    let s2 = std::thread::spawn(move || {
        let (mut st, _) = l2.accept().unwrap();
        let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
        for step in 1..=3 {
            assert!(
                read_req(&mut st)
                    .unwrap()
                    .contains("POST /v1/embeddings HTTP/1.1")
            );
            reply_json(
                &mut st,
                &format!(r#"{{"data":[{{"index":0,"embedding":[{step}.0,1.0]}}]}}"#),
                false,
            );
        }
    });
    let ka = OpenAiCompatible::from_spec(
        ecfg(format!("http://{a2}/v1/embeddings"), None, 2),
        handle.clone(),
    )?;
    assert_eq!(
        (ka.embed(&["1"])?, ka.embed(&["2"])?),
        (vec![vec![1.0, 1.0]], vec![vec![2.0, 1.0]])
    );
    let rt_ct = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    assert_eq!(
        rt_ct.block_on(async { ka.embed(&["3"]) })?,
        vec![vec![3.0, 1.0]]
    );
    s2.join().unwrap();

    let l3 = TcpListener::bind("127.0.0.1:0")?;
    let a3 = l3.local_addr()?;
    let (release_timeout_tx, release_timeout_rx) = std::sync::mpsc::channel::<()>();
    let s3 = std::thread::spawn(move || {
        for r in [
            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/meta\r\nContent-Length: 8\r\nConnection: close\r\n\r\nredirect".into(),
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_EMBED_RESPONSE_BYTES + 1),
        ] {
            let (mut st, _) = l3.accept().unwrap();
            let _ = (read_req(&mut st), st.write_all(r.as_bytes()));
        }
        let (mut st, _) = l3.accept().unwrap();
        let _ = (read_req(&mut st), st.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"));
        let (chunk, hdr) = (vec![b'a'; 1024 * 1024], format!("{:x}\r\n", 1024 * 1024));
        for _ in 0..17 {
            if st.write_all(hdr.as_bytes()).is_err()
                || st.write_all(&chunk).is_err()
                || st.write_all(b"\r\n").is_err()
            {
                break;
            }
        }
        for j in [
            r#"{"data":[{"index":0,"embedding":[1.0]}]}"#,
            r#"{"data":[{"index":0,"embedding":[1.0,2.0]},{"index":0,"embedding":[3.0,4.0]}]}"#,
        ] {
            let (mut st, _) = l3.accept().unwrap();
            let _ = read_req(&mut st);
            reply_json(&mut st, j, true);
        }
        let (mut st, _) = l3.accept().unwrap();
        let _ = read_req(&mut st);
        let _ = release_timeout_rx.recv();
    });
    let le = OpenAiCompatible::from_spec(
        ecfg(format!("http://{a3}/v1/embeddings"), None, 2),
        handle.clone(),
    )?;
    let r_err = le.embed(&["r"]).unwrap_err();
    assert!(matches!(r_err, Error::Backend(_)) && r_err.to_string().contains("HTTP 302"));
    assert!(matches!(
        le.embed(&["cl"]),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        le.embed(&["ch"]),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(le.embed(&["d"]), Err(Error::InvalidArgument(_))));
    assert!(matches!(
        le.embed(&["a", "b"]),
        Err(Error::InvalidArgument(_))
    ));
    let te =
        OpenAiCompatible::from_spec(ecfg(format!("http://{a3}/v1/embeddings"), None, 2), handle)?
            .with_timeout(Duration::from_millis(80));
    let t_err = te.embed(&["t"]).unwrap_err();
    drop(release_timeout_tx);
    assert!(matches!(t_err, Error::Backend(_)) && t_err.to_string().contains("timed out"));
    s3.join().unwrap();
    Ok(())
}
