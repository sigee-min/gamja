//! End-to-end multi-pod (`K >= 4`) conformance tests for stateless `gamja-gw-kvstore`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;
#[path = "e2e_kvstore/kvstore_generation.rs"]
mod kvstore_generation;
pub use gamja_agent::test_support::replicated_pair;

use common::{
    LiveKvStoreStack, PresignTokenParams, RespTestClient, create_oidc_role_in_ns,
    generate_kvstore_auth_token, mint_akia_key_in_ns, mint_asia_sts_creds_in_ns,
};
use gamja_gateway::kvstore::{KvGatewayConfig, KvTlsMode, PreAuthMemoryBudget};
use kvstore::{RespValue, engine::ERR_NOAUTH};
use pki::now_secs;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn presign(
    service: &str,
    user: &str,
    ak: &str,
    sk: &str,
    session_token: Option<&str>,
    epoch_secs: u64,
    expires_secs: u64,
) -> String {
    generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service,
        user,
        access_key: ak,
        secret_key: sk,
        session_token,
        epoch_secs,
        expires_secs,
    })
}

#[tokio::test]
async fn e2e_auth_sigv4_oidc_noauth_isolation_and_pipelined_data_types() {
    let stack = LiveKvStoreStack::start().await;
    let authority = Arc::clone(&stack.id_authority);

    // 0. ZERO DDB polling while no subscribers exist on either pod.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        (
            stack.pod_a.pubsub().active_poller_count().await,
            stack.pod_b.pubsub().active_poller_count().await,
            stack.pod_a.pubsub().ddb_poll_count(),
            stack.pod_b.pubsub().ddb_poll_count(),
        ),
        (0, 0, 0, 0)
    );

    // 1. `:9090` probes (/livez, /readyz, /metrics) serve 200 OK.
    let metrics_addr = stack.pod_a.metrics_addr().expect("pod_a metrics enabled");
    for path in ["/livez", "/readyz", "/metrics"] {
        let mut s = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200"), "{path} failed: {resp}");
    }

    // 2. Unauthenticated connection: PING, HELLO 3 work; GET/SET/SCAN/PUBLISH/SUBSCRIBE -> -NOAUTH.
    let mut unauth = stack.connect_pod_a_tls().await;
    assert_eq!(unauth.cmd(&["PING"]).await, RespValue::pong());
    let hello = unauth.cmd(&["HELLO", "3"]).await;
    assert!(matches!(hello, RespValue::Map(_)));
    for blocked in [
        &["GET", "secret"][..],
        &["SET", "k", "v"][..],
        &["SCAN", "0"][..],
        &["PUBLISH", "ch", "m"][..],
        &["SUBSCRIBE", "ch"][..],
    ] {
        assert_eq!(
            unauth.cmd(blocked).await,
            RespValue::error(ERR_NOAUTH),
            "command {blocked:?} must require AUTH"
        );
    }
    assert_eq!(unauth.cmd(&["QUIT"]).await, RespValue::ok());
    assert!(unauth.wait_eof(Duration::from_secs(1)).await);

    // 3. Provision tenant-a (SigV4 elasticache AKIA + kvstore ASIA STS + OIDC JWT) & tenant-b (SigV4 AKIA).
    let allow_a = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:tenant-a:cluster:default"}]}"#;
    let allow_b = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:tenant-b:cluster:default"}]}"#;
    let deny_all = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kvstore:Connect","Resource":"*"}]}"#;

    let (ak_a, sk_a) = mint_akia_key_in_ns(&authority, "tenant-a", "kv-a-akia", allow_a).await;
    let (asia_a, asia_sk_a, asia_tok_a) =
        mint_asia_sts_creds_in_ns(&authority, "tenant-a", "kv-a-sts-role", allow_a).await;
    let (ak_b, sk_b) = mint_akia_key_in_ns(&authority, "tenant-b", "kv-b-akia", allow_b).await;
    let (ak_deny, sk_deny) =
        mint_akia_key_in_ns(&authority, "tenant-a", "kv-a-denied", deny_all).await;
    let oidc_role_arn = create_oidc_role_in_ns(
        &authority,
        "tenant-a",
        "kv-oidc-role",
        "alice-oidc",
        allow_a,
    );
    stack.create_cluster("tenant-a", "default");
    stack.create_cluster("tenant-b", "default");
    stack.sync_all_pods_authz();

    let now = now_secs();

    // 4a. Presigned SigV4 `elasticache` AKIA over ServerTls (Pod A).
    let tok_a = presign("elasticache", "alice", &ak_a, &sk_a, None, now, 900);
    let mut client_a = stack.connect_pod_a_tls().await;
    assert_eq!(
        client_a.cmd(&["AUTH", "alice", &tok_a]).await,
        RespValue::ok()
    );
    assert_eq!(
        client_a.cmd(&["SET", "shared-key", "from-tenant-a"]).await,
        RespValue::ok()
    );

    // 4b. Presigned SigV4 `kvstore` ASIA STS over EdgeMtls (Pod B) via `HELLO 3 AUTH`.
    let tok_sts = presign(
        "kvstore",
        "sts-user",
        &asia_a,
        &asia_sk_a,
        Some(&asia_tok_a),
        now,
        600,
    );
    let mut client_a_sts = stack.connect_pod_b_edge_mtls().await;
    assert!(matches!(
        client_a_sts
            .cmd(&["HELLO", "3", "AUTH", "sts-user", &tok_sts])
            .await,
        RespValue::Map(_)
    ));
    assert_eq!(
        client_a_sts.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("from-tenant-a")
    );

    // 4c. OIDC JWT Bearer Token auth (`AUTH default "Bearer <jwt>"`) binds to tenant-a!
    let bearer = format!(
        "Bearer {}",
        stack.sign_oidc_jwt("alice-oidc", &oidc_role_arn)
    );
    let mut client_oidc = stack.connect_pod_a_tls().await;
    assert!(matches!(
        client_oidc.cmd(&["AUTH", &bearer]).await,
        RespValue::SimpleError(_)
    ));
    stack.create_cluster("tenant-a", "restricted");
    assert!(
        matches!(client_oidc.cmd(&["AUTH", "restricted", &bearer]).await, RespValue::SimpleError(msg) if msg.starts_with(b"NOPERM"))
    );
    assert_eq!(
        client_oidc.cmd(&["AUTH", "default", &bearer]).await,
        RespValue::ok()
    );
    assert_eq!(
        client_oidc.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("from-tenant-a")
    );

    // 5. Strict cross-tenant isolation & fail-closed auth checks.
    let tok_b = presign("kvstore", "bob", &ak_b, &sk_b, None, now, 900);
    let mut client_b = stack.connect_pod_a_tls().await;
    assert_eq!(
        client_b.cmd(&["AUTH", "bob", &tok_b]).await,
        RespValue::ok()
    );
    assert_eq!(client_b.cmd(&["GET", "shared-key"]).await, RespValue::Null);
    assert_eq!(
        client_b.cmd(&["SET", "shared-key", "from-tenant-b"]).await,
        RespValue::ok()
    );
    assert_eq!(
        client_a.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("from-tenant-a")
    );
    assert!(matches!(
        client_a.cmd(&["AUTH", "bob", &tok_b]).await,
        RespValue::SimpleError(_)
    ));

    let mut bad = stack.connect_pod_a_tls().await;
    for (u, tok) in [
        (
            "alice",
            presign(
                "kvstore",
                "alice",
                &ak_a,
                &sk_a,
                None,
                now.saturating_sub(1_200),
                60,
            ),
        ),
        (
            "alice",
            presign("kvstore", "alice", &ak_a, &sk_a, None, now, 901),
        ),
        ("wrong-user", tok_a),
        (
            "alice",
            presign("kvstore", "alice", &ak_deny, &sk_deny, None, now, 300),
        ),
    ] {
        assert!(matches!(
            bad.cmd(&["AUTH", u, &tok]).await,
            RespValue::SimpleError(_)
        ));
    }

    let mut wrong_role = RespTestClient::connect_edge_mtls(
        stack.pod_b.resp_addr(),
        &stack.ca_pem,
        &stack.wrong_role_cert_pem,
        &stack.wrong_role_key_pem,
    )
    .await;
    wrong_role.write_cmd(&["PING"]).await;
    assert!(wrong_role.wait_eof(Duration::from_secs(1)).await);

    // 6. Pipelined String/Hash/List/Set/ZSet, SCAN across K>=4 shards, TTL expiry, DEL zero-residual.
    let tok_pipe = tenant_token(&stack, "tenant-pipe").await;
    let mut client = stack.connect_pod_a_tls().await;
    assert_eq!(client.cmd(&["AUTH", "u", &tok_pipe]).await, RespValue::ok());
    client
        .write_pipeline(&[
            vec!["SET", "s:1", "10"],
            vec!["INCR", "s:1"],
            vec!["GET", "s:1"],
            vec!["HSET", "h:1", "f1", "v1", "f2", "v2"],
            vec!["HGET", "h:1", "f2"],
            vec!["RPUSH", "l:1", "a", "b", "c"],
            vec!["LRANGE", "l:1", "0", "-1"],
            vec!["SADD", "set:1", "x", "y"],
            vec!["SCARD", "set:1"],
            vec!["ZADD", "z:1", "1.5", "m1", "2.5", "m2"],
            vec!["ZSCORE", "z:1", "m2"],
            vec!["ZCARD", "z:1"],
        ])
        .await;
    let expected = [
        RespValue::ok(),
        RespValue::integer(11),
        RespValue::bulk("11"),
        RespValue::integer(2),
        RespValue::bulk("v2"),
        RespValue::integer(3),
        RespValue::Array(vec![
            RespValue::bulk("a"),
            RespValue::bulk("b"),
            RespValue::bulk("c"),
        ]),
        RespValue::integer(2),
        RespValue::integer(2),
        RespValue::integer(2),
        RespValue::bulk("2.5"),
        RespValue::integer(2),
    ];
    for want in expected {
        assert_eq!(client.read_frame().await.unwrap(), want);
    }
    let (mut cursor, mut found) = ("0".to_owned(), Vec::new());
    loop {
        let RespValue::Array(parts) = client.cmd(&["SCAN", &cursor, "COUNT", "20"]).await else {
            panic!("SCAN");
        };
        let [RespValue::BulkString(next_cur), RespValue::Array(keys)] = parts.as_slice() else {
            panic!("SCAN shape");
        };
        for k in keys {
            if let RespValue::BulkString(kb) = k {
                found.push(String::from_utf8(kb.to_vec()).unwrap());
            }
        }
        cursor = String::from_utf8(next_cur.to_vec()).unwrap();
        if cursor == "0" {
            break;
        }
    }
    found.sort();
    assert_eq!(found, vec!["h:1", "l:1", "s:1", "set:1", "z:1"]);
    assert_eq!(
        client.cmd(&["SET", "ttl:1", "ephemeral", "PX", "80"]).await,
        RespValue::ok()
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(client.cmd(&["GET", "ttl:1"]).await, RespValue::Null);
    assert_eq!(client.cmd(&["DEL", "ttl:1"]).await, RespValue::integer(0));
    assert_eq!(
        client
            .cmd(&["DEL", "s:1", "h:1", "l:1", "set:1", "z:1"])
            .await,
        RespValue::integer(5)
    );
    let (_, id) = stack.kvstore_data_table();
    let rt = stack
        .agent
        .table_router()
        .unwrap()
        .engine_for_table(id)
        .unwrap();
    for _ in 0..16 {
        rt.kv_retirement_step().unwrap();
    }
    assert_eq!(
        stack.count_keyspace_rows(
            "tenant-pipe",
            "default",
            0,
            &["s:1", "h:1", "l:1", "set:1", "z:1", "ttl:1"]
        ),
        0
    );

    // 7. Same-pod & cross-pod Pub/Sub + slow-subscriber OOM guard.
    let tok_ps_a = tenant_token(&stack, "tenant-ps-a").await;
    let tok_ps_b = tenant_token(&stack, "tenant-ps-b").await;
    let mut pub_a = stack.connect_pod_a_tls().await;
    let mut local_sub_a = stack.connect_pod_a_tls().await;
    let mut slow_sub = stack.connect_pod_a_tls().await;
    let mut healthy_sub = stack.connect_pod_a_tls().await;
    for c in [
        &mut pub_a,
        &mut local_sub_a,
        &mut slow_sub,
        &mut healthy_sub,
    ] {
        assert_eq!(c.cmd(&["AUTH", "u", &tok_ps_a]).await, RespValue::ok());
    }
    assert_eq!(
        local_sub_a.cmd(&["SUBSCRIBE", "news.tech"]).await,
        RespValue::Array(vec![
            RespValue::bulk("subscribe"),
            RespValue::bulk("news.tech"),
            RespValue::integer(1),
        ])
    );
    let mut remote_sub_b = stack.connect_pod_b_edge_mtls().await;
    assert!(matches!(
        remote_sub_b
            .cmd(&["HELLO", "3", "AUTH", "u", &tok_ps_a])
            .await,
        RespValue::Map(_)
    ));
    assert_eq!(
        remote_sub_b.cmd(&["SUBSCRIBE", "news.tech"]).await,
        RespValue::Push(vec![
            RespValue::bulk("subscribe"),
            RespValue::bulk("news.tech"),
            RespValue::integer(1),
        ])
    );
    assert_eq!(
        remote_sub_b.cmd(&["PSUBSCRIBE", "news.*"]).await,
        RespValue::Push(vec![
            RespValue::bulk("psubscribe"),
            RespValue::bulk("news.*"),
            RespValue::integer(2),
        ])
    );
    let mut tenant_b_sub = stack.connect_pod_b_edge_mtls().await;
    assert_eq!(
        tenant_b_sub.cmd(&["AUTH", "u", &tok_ps_b]).await,
        RespValue::ok()
    );
    let _ = tenant_b_sub.cmd(&["SUBSCRIBE", "news.tech"]).await;

    assert_eq!(
        pub_a.cmd(&["PUBLISH", "news.tech", "rust-2024"]).await,
        RespValue::integer(1)
    );
    assert_eq!(
        local_sub_a
            .read_frame_timeout(Duration::from_millis(200))
            .await,
        Some(RespValue::Array(vec![
            RespValue::bulk("message"),
            RespValue::bulk("news.tech"),
            RespValue::bulk("rust-2024"),
        ]))
    );
    let f1 = remote_sub_b
        .read_frame_timeout(Duration::from_secs(2))
        .await
        .expect("remote Pod B must receive cross-pod message");
    let f2 = remote_sub_b
        .read_frame_timeout(Duration::from_secs(2))
        .await
        .expect("remote Pod B must receive cross-pod pmessage");
    let expected_msg = RespValue::Push(vec![
        RespValue::bulk("message"),
        RespValue::bulk("news.tech"),
        RespValue::bulk("rust-2024"),
    ]);
    let expected_pmsg = RespValue::Push(vec![
        RespValue::bulk("pmessage"),
        RespValue::bulk("news.*"),
        RespValue::bulk("news.tech"),
        RespValue::bulk("rust-2024"),
    ]);
    assert!(
        (f1 == expected_msg && f2 == expected_pmsg) || (f1 == expected_pmsg && f2 == expected_msg),
        "unexpected remote frames: {f1:?}, {f2:?}"
    );
    assert_eq!(
        local_sub_a
            .read_frame_timeout(Duration::from_millis(120))
            .await,
        None,
        "Pod A must not echo its own publish back to local subscribers"
    );
    assert_eq!(
        tenant_b_sub
            .read_frame_timeout(Duration::from_millis(120))
            .await,
        None,
        "tenant-b must not receive tenant-a publishes"
    );

    let _ = slow_sub.cmd(&["SUBSCRIBE", "burst"]).await;
    let _ = healthy_sub.cmd(&["SUBSCRIBE", "burst"]).await;
    let payload = "B".repeat(32 * 1024);
    let mut evicted = false;
    for _ in 0..200 {
        let delivered = pub_a.cmd(&["PUBLISH", "burst", &payload]).await;
        let frame = healthy_sub
            .read_frame_timeout(Duration::from_secs(1))
            .await
            .expect("healthy subscriber must keep receiving");
        assert!(matches!(frame, RespValue::Array(_)));
        if delivered == RespValue::integer(1) {
            evicted = true;
            break;
        }
    }
    assert!(evicted && slow_sub.wait_eof(Duration::from_secs(2)).await);
    for c in [
        &mut local_sub_a,
        &mut healthy_sub,
        &mut remote_sub_b,
        &mut tenant_b_sub,
    ] {
        let _ = c.cmd(&["QUIT"]).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        (
            stack.pod_a.pubsub().active_poller_count().await,
            stack.pod_b.pubsub().active_poller_count().await
        ),
        (0, 0)
    );

    stack.shutdown().await;
}

#[test]
fn unit_config_tls_and_preauth_memory_budget() {
    // 1. Non-loopback Direct plaintext mode fails closed.
    let mut cfg = KvGatewayConfig {
        public_endpoint_host: "127.0.0.1".into(),
        public_endpoint_port: 6379,
        ..Default::default()
    };
    cfg.tls.mode = KvTlsMode::Direct;
    cfg.base.bind = "0.0.0.0:6379".parse().unwrap();
    assert!(cfg.validate().is_err());

    // Loopback Direct mode is permitted for local tests.
    cfg.base.bind = "127.0.0.1:6379".parse().unwrap();
    assert!(cfg.validate().is_ok());

    // ServerTls without cert/key fails closed.
    cfg.tls.mode = KvTlsMode::ServerTls;
    assert!(cfg.validate().is_err());

    // Hard connection cap (> 512) fails closed.
    cfg.tls.mode = KvTlsMode::EdgeMtls;
    cfg.max_connections = 513;
    assert!(cfg.validate().is_err());
    cfg.max_connections = 256;
    assert!(cfg.validate().is_ok());

    // Pub/Sub poll interval must stay within MIN_POLL_INTERVAL..=MAX_POLL_INTERVAL so
    // healthy subscriptions never trip WindowFault::Gap.
    let min_poll_ms = kvstore::pubsub::MIN_POLL_INTERVAL.as_millis() as u64;
    let max_poll_ms = kvstore::pubsub::MAX_POLL_INTERVAL.as_millis() as u64;
    cfg.pubsub_poll_interval_ms = min_poll_ms - 1;
    assert!(cfg.validate().is_err());
    cfg.pubsub_poll_interval_ms = min_poll_ms;
    assert!(cfg.validate().is_ok());
    cfg.pubsub_poll_interval_ms = max_poll_ms;
    assert!(cfg.validate().is_ok());
    cfg.pubsub_poll_interval_ms = max_poll_ms + 1;
    assert!(cfg.validate().is_err());
    cfg.pubsub_poll_interval_ms = 5_000;
    assert!(cfg.validate().is_err());
    cfg.pubsub_poll_interval_ms = kvstore::pubsub::DEFAULT_POLL_INTERVAL.as_millis() as u64;
    assert!(cfg.validate().is_ok());

    // 2. PreAuthMemoryBudget strict accounting and RAII release.
    let budget = Arc::new(PreAuthMemoryBudget::new(1024));
    let mut l1 = budget.lease();
    let mut l2 = budget.lease();
    assert!(l1.try_resize(600));
    assert!(l2.try_resize(424));
    assert_eq!(budget.used(), 1024);
    assert!(!l2.try_resize(425), "budget must fail closed above limit");
    l2.shrink_to(100);
    assert_eq!(budget.used(), 700);
    drop(l1);
    assert_eq!(budget.used(), 100);
    l2.release_all();
    assert_eq!(budget.used(), 0);
}

async fn tenant_token(stack: &LiveKvStoreStack, ns: &str) -> String {
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:{ns}:cluster:default"}}]}}"#
    );
    let (ak, sk) =
        mint_akia_key_in_ns(&stack.id_authority, ns, &format!("{ns}-user"), &policy).await;
    stack.create_cluster(ns, "default");
    stack.sync_all_pods_authz();
    generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 900,
    })
}

async fn wait_until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn is_resp_error(v: &RespValue) -> bool {
    matches!(v, RespValue::SimpleError(_) | RespValue::BulkError(_))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_sessions_pipelines_wire_names_budget_unsub_and_branches() {
    use contracts::{
        branch::{AsOfPoint, BranchOwner},
        branch_stack::*,
    };
    use kvstore::{RespVersion, encode_frame, encoded_len};
    use std::{
        collections::BTreeSet,
        sync::atomic::{AtomicBool, Ordering},
    };

    let stack = LiveKvStoreStack::start().await;

    // 1. Ordered mixed pipeline, large replies, and cross-tenant SCAN isolation.
    {
        let tok_a = tenant_token(&stack, "tenant-scan-a").await;
        let tok_b = tenant_token(&stack, "tenant-scan-b").await;
        let mut a = stack.connect_pod_a_tls().await;
        let mut b = stack.connect_pod_a_tls().await;
        assert_eq!(a.cmd(&["AUTH", "u", &tok_a]).await, RespValue::ok());
        assert_eq!(b.cmd(&["AUTH", "u", &tok_b]).await, RespValue::ok());

        a.write_raw(
            b"*1\r\n$4\r\nPING\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n:7\r\n\
              *2\r\n$3\r\nGET\r\n$1\r\nk\r\n*0\r\n*1\r\n$4\r\nPING\r\n",
        )
        .await;
        let mut replies = Vec::new();
        for _ in 0..6 {
            replies.push(a.read_frame().await.unwrap());
        }
        assert_eq!(
            (&replies[0], &replies[1], &replies[3], &replies[5]),
            (
                &RespValue::pong(),
                &RespValue::ok(),
                &RespValue::bulk("v"),
                &RespValue::pong()
            )
        );
        assert!(is_resp_error(&replies[2]) && is_resp_error(&replies[4]));

        let values: Vec<String> = (0..4)
            .map(|i| char::from(b'a' + i).to_string().repeat(300 * 1024))
            .collect();
        for (i, v) in values.iter().enumerate() {
            assert_eq!(
                a.cmd(&["SET", &format!("big:{i}"), v]).await,
                RespValue::ok()
            );
        }
        for size in [1usize, 24, 64] {
            let before = stack.pod_a.plane().snapshot();
            let keys: Vec<String> = (0..size).map(|i| format!("big:{}", i % 4)).collect();
            let mut pipeline: Vec<Vec<&str>> =
                keys.iter().map(|k| vec!["GET", k.as_str()]).collect();
            pipeline.extend([vec!["SELECT", "0"], vec!["GET", "k"], vec!["PING", "tail"]]);
            a.write_pipeline(&pipeline).await;
            for i in 0..size {
                assert_eq!(
                    a.read_frame().await.unwrap(),
                    RespValue::bulk(values[i % 4].clone())
                );
            }
            assert_eq!(a.read_frame().await.unwrap(), RespValue::ok());
            assert_eq!(a.read_frame().await.unwrap(), RespValue::bulk("v"));
            assert_eq!(a.read_frame().await.unwrap(), RespValue::bulk("tail"));
            let after = stack.pod_a.plane().snapshot();
            assert_eq!(
                after.data.admitted_total - before.data.admitted_total,
                size as u64 + 1
            );
            assert_eq!(
                after.control.admitted_total - before.control.admitted_total,
                2
            );
            assert_eq!((after.data.inflight, after.control.inflight), (0, 0));
        }

        let (mut expected_a, mut expected_b) = (BTreeSet::new(), BTreeSet::new());
        for i in 0..40 {
            for (client, own, expected) in [
                (&mut a, "only-a", &mut expected_a),
                (&mut b, "only-b", &mut expected_b),
            ] {
                let (shared, unique) = (format!("shared:{i}"), format!("{own}:{i}"));
                assert_eq!(client.cmd(&["SET", &shared, own]).await, RespValue::ok());
                assert_eq!(client.cmd(&["SET", &unique, "1"]).await, RespValue::ok());
                expected.insert(shared);
                expected.insert(unique);
            }
        }
        expected_a.extend((0..4).map(|i| format!("big:{i}")));
        expected_a.insert("k".to_owned());
        for (client, expected) in [(&mut a, &expected_a), (&mut b, &expected_b)] {
            let (mut seen, mut cursor) = (BTreeSet::new(), "0".to_owned());
            for _ in 0..1_000 {
                let RespValue::Array(parts) = client.cmd(&["SCAN", &cursor, "COUNT", "7"]).await
                else {
                    panic!("SCAN array");
                };
                let [RespValue::BulkString(next), RespValue::Array(keys)] = parts.as_slice() else {
                    panic!("SCAN shape");
                };
                for key in keys {
                    let RespValue::BulkString(k) = key else {
                        panic!("non-bulk key");
                    };
                    seen.insert(String::from_utf8(k.to_vec()).unwrap());
                }
                cursor = String::from_utf8(next.to_vec()).unwrap();
                if cursor == "0" {
                    break;
                }
            }
            assert_eq!((cursor.as_str(), &seen), ("0", expected));
        }
        assert_eq!(b.cmd(&["GET", "shared:3"]).await, RespValue::bulk("only-b"));
        assert_eq!(b.cmd(&["GET", "k"]).await, RespValue::Null);
    }

    // 2. Streamed engine replies match wire bytes in RESP2 & RESP3, plus pipeline collection budget.
    {
        let token = tenant_token(&stack, "tenant-wire").await;
        let (va, vb) = ("a".repeat(48 * 1024), "b".repeat(48 * 1024));
        for version in [RespVersion::Resp2, RespVersion::Resp3] {
            let mut client = stack.connect_pod_a_tls().await;
            assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
            if version == RespVersion::Resp3 {
                assert!(matches!(
                    client.cmd(&["HELLO", "3"]).await,
                    RespValue::Map(_)
                ));
            }
            assert_eq!(
                client
                    .cmd(&["MSET", "a", &va, "b", &vb, "prior", "lead"])
                    .await,
                RespValue::ok()
            );
            client
                .write_pipeline(&[
                    vec!["PING"],
                    vec!["GET", "b"],
                    vec!["MGET", "a", "missing", "b", "a"],
                    vec!["PING", "tail"],
                ])
                .await;
            let mut expected = bytes::BytesMut::new();
            for frame in [
                RespValue::pong(),
                RespValue::bulk(vb.clone()),
                RespValue::Array(vec![
                    RespValue::bulk(va.clone()),
                    RespValue::Null,
                    RespValue::bulk(vb.clone()),
                    RespValue::bulk(va.clone()),
                ]),
                RespValue::bulk("tail"),
            ] {
                encode_frame(&frame, version, &mut expected);
            }
            assert!(client.read_wire(expected.len()).await == expected);

            let prefix = [RespValue::pong(), RespValue::bulk("lead")];
            let collection =
                |len| RespValue::Array(vec![RespValue::bulk("x".repeat(len)), RespValue::Null]);
            let overhead = prefix
                .iter()
                .map(|v| encoded_len(v, version))
                .sum::<usize>()
                + encoded_len(&collection(100_000), version)
                - 100_000;
            for extra in [0, 1] {
                let size = 256 * 1024 - overhead + extra;
                assert_eq!(
                    client.cmd(&["SET", "payload", &"x".repeat(size)]).await,
                    RespValue::ok()
                );
                client
                    .write_pipeline(&[
                        vec!["PING"],
                        vec!["GET", "prior"],
                        vec!["MGET", "payload", "absent"],
                        vec!["GET", "prior"],
                    ])
                    .await;
                for reply in &prefix {
                    assert_eq!(client.read_frame().await.as_ref(), Some(reply));
                }
                let want = if extra == 0 {
                    collection(size)
                } else {
                    RespValue::error("ERR collection exceeds response frame limit")
                };
                assert_eq!(
                    client.read_frame().await,
                    Some(want),
                    "{version:?} extra={extra}"
                );
                assert_eq!(client.read_frame().await, Some(RespValue::bulk("lead")));
                assert_eq!(client.cmd(&["PING", "done"]).await, RespValue::bulk("done"));
            }
        }
    }

    // 3. HELLO SETNAME & CLIENT SETNAME share byte limits and preserve state.
    {
        let token = tenant_token(&stack, "tenant-names").await;
        let mut client = stack.connect_pod_a_tls().await;
        assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
        let valid = "é".repeat(64);
        for prefix in [&["HELLO", "3", "SETNAME"][..], &["CLIENT", "SETNAME"][..]] {
            let mut cmd = prefix.to_vec();
            cmd.push(&valid);
            assert!(!is_resp_error(&client.cmd(&cmd).await));
            cmd.pop();
            for bad in [&format!("{valid}a"), "bad name", "bad\n"] {
                let mut rej = cmd.clone();
                rej.push(bad);
                assert!(is_resp_error(&client.cmd(&rej).await));
                assert_eq!(
                    client.cmd(&["CLIENT", "GETNAME"]).await,
                    RespValue::bulk(valid.clone())
                );
            }
            cmd.push("");
            assert!(!is_resp_error(&client.cmd(&cmd).await));
            assert_eq!(client.cmd(&["CLIENT", "GETNAME"]).await, RespValue::Null);
        }
    }

    // 4. Partial unsubscribe during concurrent delivery is ordered and bounded.
    {
        let tok = tenant_token(&stack, "tenant-unsub").await;
        let broker = Arc::clone(stack.pod_a.pubsub());
        let mut sub = stack.connect_pod_a_tls().await;
        let mut publisher = stack.connect_pod_a_tls().await;
        for c in [&mut sub, &mut publisher] {
            assert_eq!(c.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
        }
        assert!(matches!(sub.cmd(&["HELLO", "3"]).await, RespValue::Map(_)));
        sub.write_cmd(&["SUBSCRIBE", "alpha", "beta"]).await;
        for _ in 0..2 {
            assert!(matches!(sub.read_frame().await, Some(RespValue::Push(_))));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flood = {
            let stop = Arc::clone(&stop);
            tokio::spawn(async move {
                let mut i = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    let batch: Vec<(String, String)> = (0..8)
                        .flat_map(|_| {
                            i += 1;
                            [("alpha", i), ("beta", i)].map(|(c, n)| (c.to_owned(), n.to_string()))
                        })
                        .collect();
                    let cmds: Vec<Vec<&str>> = batch
                        .iter()
                        .map(|(c, n)| vec!["PUBLISH", c.as_str(), n.as_str()])
                        .collect();
                    publisher.write_pipeline(&cmds).await;
                    for _ in 0..cmds.len() {
                        assert!(matches!(
                            publisher.read_frame().await,
                            Some(RespValue::Integer(_))
                        ));
                    }
                    tokio::task::yield_now().await;
                }
                publisher
            })
        };
        let channel_of = |frame: &RespValue| -> (String, String) {
            let RespValue::Push(items) = frame else {
                panic!("unexpected {frame:?}");
            };
            let text = |v: &RespValue| match v {
                RespValue::BulkString(b) => String::from_utf8_lossy(b).into_owned(),
                RespValue::Integer(n) => n.to_string(),
                other => panic!("unexpected item {other:?}"),
            };
            (text(&items[0]), text(&items[1]))
        };
        let mut alpha_before = 0;
        while alpha_before < 32 {
            if channel_of(&sub.read_frame().await.unwrap()) == ("message".into(), "alpha".into()) {
                alpha_before += 1;
            }
        }
        sub.write_cmd(&["UNSUBSCRIBE", "alpha"]).await;
        let ack = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frame = sub.read_frame().await.expect("closed");
                if channel_of(&frame).0 == "unsubscribe" {
                    return frame;
                }
            }
        })
        .await
        .expect("unsubscribe ack starved");
        assert_eq!(
            ack,
            RespValue::Push(vec![
                RespValue::bulk("unsubscribe"),
                RespValue::bulk("alpha"),
                RespValue::integer(1)
            ])
        );
        for _ in 0..64 {
            assert_eq!(
                channel_of(&sub.read_frame().await.expect("closed")),
                ("message".into(), "beta".into())
            );
        }
        stop.store(true, Ordering::SeqCst);
        let mut publisher = flood.await.unwrap();
        assert_eq!(
            publisher.cmd(&["PUBLISH", "alpha", "late"]).await,
            RespValue::integer(0)
        );
        sub.write_cmd(&["PING"]).await;
        loop {
            match sub.read_frame().await.expect("closed") {
                RespValue::Push(_) => {}
                other => {
                    assert_eq!(other, RespValue::pong());
                    break;
                }
            }
        }
        assert_eq!(
            (
                broker.subscriber_count().await,
                broker.counters().slow_consumer_evictions
            ),
            (1, 0)
        );
    }

    // 5. KV branch sessions (OIDC + SigV4, branch isolation, expiry, pubsub isolation, delete/revoke).
    {
        let (ns, region) = ("tenant-kv", "us-east-1");
        let role = |name: &str, actions: &str| {
            let policy = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":{actions},"Resource":"*"}}]}}"#
            );
            let arn = create_oidc_role_in_ns(&stack.id_authority, ns, name, "alice", &policy);
            format!("Bearer {}", stack.sign_oidc_jwt("alice", &arn))
        };
        let token = role("reader", r#"["kvstore:Connect","branch:GetBranch"]"#);
        let no_branch = role("only-connect", r#"["kvstore:Connect"]"#);
        let no_cluster = role("only-branch", r#"["branch:GetBranch"]"#);
        let (ak, sk) = mint_akia_key_in_ns(&stack.id_authority, ns, "signed", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kvstore:Connect","branch:GetBranch"],"Resource":"*"}]}"#).await;
        stack.create_cluster(ns, "cache");
        stack.sync_all_pods_authz();
        let catalog = stack.console_pool.branch_client().unwrap();
        let ctx = StackAuthContext::new(
            "alice",
            BranchOwner::parse(format!("v1 {} {ns} sub alice", stack.oidc.issuer)).unwrap(),
            region,
        );
        let fork = |ctx: &StackAuthContext, name: &str| {
            catalog
                .create(
                    ctx,
                    CreateStackReq {
                        name: name.into(),
                        members: vec![MemberSpec::new(MemberService::Kv, "cache")],
                        as_of: AsOfPoint::Latest,
                        creation_token: None,
                    },
                )
                .unwrap()
        };
        let mut main = stack.connect_pod_a_tls().await;
        assert_eq!(main.cmd(&["AUTH", "cache", &token]).await, RespValue::ok());
        assert_eq!(
            main.cmd(&["SET", "shared", "before"]).await,
            RespValue::ok()
        );
        fork(&ctx, "left");
        fork(&ctx, "right");
        assert_eq!(main.cmd(&["SET", "shared", "main"]).await, RespValue::ok());
        let mut left = stack.connect_pod_a_tls().await;
        for bad in [
            "@left",
            "cache@",
            "cache@left@right",
            "cache@main",
            "cache@../left",
        ] {
            assert!(is_resp_error(&left.cmd(&["AUTH", bad, &token]).await));
        }
        for denied in [&no_cluster, &no_branch] {
            assert!(is_resp_error(
                &left.cmd(&["AUTH", "cache@left", denied]).await
            ));
        }
        assert_eq!(
            left.cmd(&["AUTH", "cache@left", &token]).await,
            RespValue::ok()
        );
        assert_eq!(
            left.cmd(&["GET", "shared"]).await,
            RespValue::bulk("before")
        );
        assert!(is_resp_error(
            &left.cmd(&["AUTH", "cache@right", &token]).await
        ));
        assert_eq!(
            left.cmd(&["MSET", "shared", "left", "second", "2"]).await,
            RespValue::ok()
        );
        let mut right = stack.connect_pod_b_edge_mtls().await;
        assert!(matches!(
            right
                .cmd(&["HELLO", "3", "AUTH", "cache@right", &token])
                .await,
            RespValue::Map(_)
        ));
        assert_eq!(
            right.cmd(&["GET", "shared"]).await,
            RespValue::bulk("before")
        );
        assert_eq!(main.cmd(&["GET", "shared"]).await, RespValue::bulk("main"));
        assert_eq!(left.cmd(&["GET", "shared"]).await, RespValue::bulk("left"));
        assert_eq!(
            left.cmd(&["PEXPIRE", "shared", "50"]).await,
            RespValue::integer(1)
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(left.cmd(&["GET", "shared"]).await, RespValue::Null);
        assert_eq!(main.cmd(&["GET", "shared"]).await, RespValue::bulk("main"));
        let mut sub = stack.connect_pod_b_edge_mtls().await;
        assert_eq!(
            sub.cmd(&["AUTH", "cache@left", &token]).await,
            RespValue::ok()
        );
        assert!(matches!(
            sub.cmd(&["SUBSCRIBE", "news"]).await,
            RespValue::Array(_)
        ));
        right.cmd(&["PUBLISH", "news", "wrong"]).await;
        main.cmd(&["PUBLISH", "news", "main"]).await;
        left.cmd(&["PUBLISH", "news", "left"]).await;
        assert_eq!(
            sub.read_frame_timeout(Duration::from_secs(3)).await,
            Some(RespValue::Array(vec![
                RespValue::bulk("message"),
                RespValue::bulk("news"),
                RespValue::bulk("left")
            ]))
        );
        let signing = stack
            .id_authority
            .signing_session(&ak)
            .await
            .unwrap()
            .unwrap();
        let owner = BranchOwner::try_from(signing.authz_principal().unwrap()).unwrap();
        fork(&StackAuthContext::new("signed", owner, region), "signed");
        let sig = generate_kvstore_auth_token(&PresignTokenParams {
            host_port: "cache@signed",
            region,
            service: "kvstore",
            user: "u",
            access_key: &ak,
            secret_key: &sk,
            session_token: None,
            epoch_secs: now_secs(),
            expires_secs: 900,
        });
        let mut signed = stack.connect_pod_a_tls().await;
        assert_eq!(signed.cmd(&["AUTH", "u", &sig]).await, RespValue::ok());
        assert_eq!(
            signed.cmd(&["GET", "shared"]).await,
            RespValue::bulk("main")
        );
        catalog
            .delete(&ctx, DeleteStackReq::by_name("left"))
            .unwrap();
        fork(&ctx, "left");
        assert!(is_resp_error(&left.cmd(&["SET", "shared", "stale"]).await));
        role("reader", r#"["kvstore:Connect"]"#);
        stack.sync_all_pods_authz();
        assert!(is_resp_error(&right.cmd(&["GET", "shared"]).await));
    }

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_subscribed_mode_large_ack_groups_and_stalled_write_deadline() {
    let stack = LiveKvStoreStack::start_with(|cfg| cfg.idle_timeout_seconds = 1).await;
    let broker = Arc::clone(stack.pod_a.pubsub());

    // 1. RESP2/RESP3 subscribed mode, broker release, and stalled writer deadline.
    {
        let tok = tenant_token(&stack, "tenant-subs").await;
        let (mut r2, mut r3, mut publisher) = (
            stack.connect_pod_a_tls().await,
            stack.connect_pod_a_tls().await,
            stack.connect_pod_a_tls().await,
        );
        for c in [&mut r2, &mut r3, &mut publisher] {
            assert_eq!(c.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
        }
        assert_eq!(
            r2.cmd(&["SUBSCRIBE", "news"]).await,
            RespValue::Array(vec![
                RespValue::bulk("subscribe"),
                RespValue::bulk("news"),
                RespValue::integer(1)
            ])
        );
        assert_eq!(broker.subscriber_count().await, 1);
        assert_eq!(
            r2.cmd(&["PING"]).await,
            RespValue::Array(vec![RespValue::bulk("pong"), RespValue::bulk("")])
        );
        assert_eq!(
            r2.cmd(&["PING", "hi"]).await,
            RespValue::Array(vec![RespValue::bulk("pong"), RespValue::bulk("hi")])
        );
        assert!(is_resp_error(&r2.cmd(&["GET", "x"]).await));
        assert_eq!(
            r2.cmd(&["HELLO", "3"]).await,
            RespValue::error(
                "ERR only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT allowed in this context"
            )
        );
        assert_eq!(
            r2.cmd(&["UNSUBSCRIBE"]).await,
            RespValue::Array(vec![
                RespValue::bulk("unsubscribe"),
                RespValue::bulk("news"),
                RespValue::integer(0)
            ])
        );
        assert_eq!(broker.subscriber_count().await, 0);
        assert_eq!(r2.cmd(&["PING"]).await, RespValue::pong());
        assert!(matches!(r2.cmd(&["HELLO", "3"]).await, RespValue::Map(_)));

        assert!(matches!(r3.cmd(&["HELLO", "3"]).await, RespValue::Map(_)));
        assert!(matches!(
            r3.cmd(&["SUBSCRIBE", "news"]).await,
            RespValue::Push(_)
        ));
        assert_eq!(
            publisher.cmd(&["PUBLISH", "news", "m1"]).await,
            RespValue::integer(1)
        );
        r3.write_pipeline(&[vec!["SET", "a", "1"], vec!["GET", "a"], vec!["PING"]])
            .await;
        let (mut pushes, mut replies) = (Vec::new(), Vec::new());
        while replies.len() < 3 {
            match r3.read_frame().await.unwrap() {
                RespValue::Push(p) => pushes.push(p),
                other => replies.push(other),
            }
        }
        assert_eq!(
            replies,
            vec![RespValue::ok(), RespValue::bulk("1"), RespValue::pong()]
        );
        if pushes.is_empty() {
            let RespValue::Push(p) = r3.read_frame().await.unwrap() else {
                panic!("expected push");
            };
            pushes.push(p);
        }
        assert_eq!(pushes[0][2], RespValue::bulk("m1"));
        let big = "z".repeat(256 * 1024);
        assert_eq!(r3.cmd(&["SET", "big", &big]).await, RespValue::ok());
        r3.write_pipeline(&(0..128).map(|_| vec!["GET", "big"]).collect::<Vec<_>>())
            .await;
        wait_until("stalled subscriber closed", async || {
            broker.subscriber_count().await == 0
        })
        .await;
    }

    // 2. Large ack groups resume in order with and without registration + stalled duplicate subscribe release.
    {
        let token = tenant_token(&stack, "tenant-acks").await;
        let mut client = stack.connect_pod_a_tls().await;
        assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
        let names: Vec<_> = (0..600).map(|i| format!("{i:0512}")).collect();
        let mut command = vec!["UNSUBSCRIBE"];
        command.extend(names.iter().map(String::as_str));
        for registered in [false, true] {
            if registered {
                let mut publisher = stack.connect_pod_a_tls().await;
                assert_eq!(publisher.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
                assert!(matches!(
                    client.cmd(&["SUBSCRIBE", &names[0]]).await,
                    RespValue::Array(_)
                ));
                assert_eq!(
                    publisher.cmd(&["PUBLISH", &names[0], "before"]).await,
                    RespValue::integer(1)
                );
            }
            client
                .write_pipeline(&[command.clone(), vec!["PING"]])
                .await;
            if registered {
                assert_eq!(
                    client.read_frame().await,
                    Some(RespValue::Array(vec![
                        RespValue::bulk("message"),
                        RespValue::bulk(names[0].clone()),
                        RespValue::bulk("before")
                    ]))
                );
            }
            for name in &names {
                assert_eq!(
                    client.read_frame().await,
                    Some(RespValue::Array(vec![
                        RespValue::bulk("unsubscribe"),
                        RespValue::bulk(name.clone()),
                        RespValue::integer(0)
                    ]))
                );
            }
            assert_eq!(client.read_frame().await, Some(RespValue::pong()));
        }
        assert!(matches!(
            client.cmd(&["SUBSCRIBE", &names[0]]).await,
            RespValue::Array(_)
        ));
        let mut duplicate = vec!["SUBSCRIBE"];
        duplicate.extend(std::iter::repeat_n(names[0].as_str(), 600));
        tokio::select! {
            _ = async { loop { client.write_cmd(&duplicate).await; } } => unreachable!(),
            () = wait_until("stalled ack writer released", async || broker.subscriber_count().await == 0) => {}
        }
    }

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_preauth_budget_accounts_live_buffers_until_auth() {
    let budget_bytes = 3 * gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE;
    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.preauth_memory_budget_bytes = budget_bytes;
        cfg.handshake_timeout_seconds = 3;
    })
    .await;
    let tok = tenant_token(&stack, "tenant-preauth").await;
    let budget = Arc::clone(stack.pod_a.preauth_budget());
    assert_eq!(budget.used(), 0);
    let (mut c1, mut c2, mut c3) = (
        stack.connect_pod_a_tls().await,
        stack.connect_pod_a_tls().await,
        stack.connect_pod_a_tls().await,
    );
    for c in [&mut c1, &mut c2, &mut c3] {
        assert_eq!(c.cmd(&["PING"]).await, RespValue::pong());
    }
    assert_eq!(budget.used(), budget_bytes);
    let mut c4 = stack.connect_pod_a_tls().await;
    assert!(
        is_resp_error(&c4.read_frame().await.unwrap()) && c4.wait_eof(Duration::from_secs(2)).await
    );
    let mut partial = b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$15000\r\n".to_vec();
    partial.extend(std::iter::repeat_n(b'a', 6_000));
    c3.write_raw(&partial).await;
    assert!(
        is_resp_error(&c3.read_frame().await.unwrap()) && c3.wait_eof(Duration::from_secs(2)).await
    );
    wait_until("closed session released", async || {
        budget.used() == 2 * gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE
    })
    .await;
    assert_eq!(c1.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
    assert_eq!(
        budget.used(),
        gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE
    );
    assert_eq!(c1.cmd(&["SET", "after-auth", "1"]).await, RespValue::ok());
    let mut closed = false;
    for _ in 0..40 {
        c2.write_cmd(&["PING"]).await;
        if c2
            .read_frame_timeout(Duration::from_millis(200))
            .await
            .is_none()
        {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(closed, "pre-auth session must close at auth deadline");
    wait_until("all pre-auth charges released", async || budget.used() == 0).await;
    assert_eq!(c1.cmd(&["GET", "after-auth"]).await, RespValue::bulk("1"));
    stack.shutdown().await;
}
