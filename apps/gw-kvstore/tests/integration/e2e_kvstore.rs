//! End-to-end multi-pod (`K >= 4`) conformance tests for stateless `gamja-gw-kvstore`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
#[path = "e2e_kvstore/kvstore_generation.rs"]
mod kvstore_generation;
#[path = "../../../agent/tests/integration/replicated_pair.rs"]
pub mod replicated_pair;

use common::{
    LiveKvStoreStack, PresignTokenParams, RespTestClient, create_oidc_role_in_ns,
    generate_kvstore_auth_token, mint_akia_key_in_ns, mint_asia_sts_creds_in_ns,
};
use gamja_gw_kvstore::{KvGatewayConfig, KvTlsMode, PreAuthMemoryBudget};
use kvstore::{RespValue, engine::ERR_NOAUTH};
use pki::now_secs;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn e2e_auth_sigv4_oidc_noauth_and_strict_tenant_isolation() {
    let stack = LiveKvStoreStack::start().await;
    let authority = Arc::clone(&stack.id_authority);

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
    let tok_a = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "elasticache",
        user: "alice",
        access_key: &ak_a,
        secret_key: &sk_a,
        session_token: None,
        epoch_secs: now,
        expires_secs: 900,
    });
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
    let tok_sts = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "sts-user",
        access_key: &asia_a,
        secret_key: &asia_sk_a,
        session_token: Some(&asia_tok_a),
        epoch_secs: now,
        expires_secs: 600,
    });
    let mut client_a_sts = stack.connect_pod_b_edge_mtls().await;
    let hello_sts = client_a_sts
        .cmd(&["HELLO", "3", "AUTH", "sts-user", &tok_sts])
        .await;
    assert!(matches!(hello_sts, RespValue::Map(_)));
    assert_eq!(
        client_a_sts.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("from-tenant-a")
    );

    // 4c. OIDC JWT Bearer Token auth (`AUTH default "Bearer <jwt>"`) binds to tenant-a!
    let jwt = stack.oidc.sign_jwt("alice-oidc", &oidc_role_arn);
    let bearer = format!("Bearer {jwt}");
    let mut client_oidc = stack.connect_pod_a_tls().await;
    assert!(matches!(
        client_oidc.cmd(&["AUTH", &bearer]).await,
        RespValue::SimpleError(_)
    ));
    stack.create_cluster("tenant-a", "restricted");
    assert!(
        matches!(client_oidc.cmd(&["AUTH","restricted",&bearer]).await,RespValue::SimpleError(msg) if msg.starts_with(b"NOPERM"))
    );
    assert_eq!(
        client_oidc.cmd(&["AUTH", "default", &bearer]).await,
        RespValue::ok()
    );
    assert_eq!(
        client_oidc.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("from-tenant-a")
    );

    // 5. Strict cross-tenant isolation: tenant-b cannot read or scan tenant-a's key,
    //    and tenant-a cannot re-AUTH into tenant-b on the same connection!
    let tok_b = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "bob",
        access_key: &ak_b,
        secret_key: &sk_b,
        session_token: None,
        epoch_secs: now,
        expires_secs: 900,
    });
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
    let reauth_err = client_a.cmd(&["AUTH", "bob", &tok_b]).await;
    assert!(
        matches!(reauth_err, RespValue::SimpleError(_)),
        "namespace switch on existing connection must fail closed: {reauth_err:?}"
    );

    // 6. Fail-closed auth checks: expired token, expires > 900, user mismatch, denied policy, wrong Edge role.
    let expired_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "alice",
        access_key: &ak_a,
        secret_key: &sk_a,
        session_token: None,
        epoch_secs: now.saturating_sub(1_200),
        expires_secs: 60,
    });
    let too_long_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "alice",
        access_key: &ak_a,
        secret_key: &sk_a,
        session_token: None,
        epoch_secs: now,
        expires_secs: 901,
    });
    let denied_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "alice",
        access_key: &ak_deny,
        secret_key: &sk_deny,
        session_token: None,
        epoch_secs: now,
        expires_secs: 300,
    });
    let mut bad = stack.connect_pod_a_tls().await;
    assert!(matches!(
        bad.cmd(&["AUTH", "alice", &expired_tok]).await,
        RespValue::SimpleError(_)
    ));
    assert!(matches!(
        bad.cmd(&["AUTH", "alice", &too_long_tok]).await,
        RespValue::SimpleError(_)
    ));
    assert!(matches!(
        bad.cmd(&["AUTH", "wrong-user", &tok_a]).await,
        RespValue::SimpleError(_)
    ));
    assert!(matches!(
        bad.cmd(&["AUTH", "alice", &denied_tok]).await,
        RespValue::SimpleError(_)
    ));

    // Wrong PeerRole on EdgeMtls listener is closed before reading any RESP frame.
    let mut wrong_role = RespTestClient::connect_edge_mtls(
        stack.pod_b.resp_addr(),
        &stack.ca_pem,
        &stack.wrong_role_cert_pem,
        &stack.wrong_role_key_pem,
    )
    .await;
    wrong_role.write_cmd(&["PING"]).await;
    assert!(
        wrong_role.wait_eof(Duration::from_secs(1)).await,
        "non-Edge peer must be rejected by EdgeMtls listener"
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_pipelined_data_types_ttl_del_zero_residual_k4() {
    let stack = LiveKvStoreStack::start().await;
    let authority = Arc::clone(&stack.id_authority);
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:tenant-pipe:cluster:default"}]}"#;
    let (ak, sk) = mint_akia_key_in_ns(&authority, "tenant-pipe", "pipe-user", policy).await;
    stack.create_cluster("tenant-pipe", "default");
    stack.sync_all_pods_authz();

    let tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "pipe",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 900,
    });

    let mut client = stack.connect_pod_a_tls().await;
    assert_eq!(client.cmd(&["AUTH", "pipe", &tok]).await, RespValue::ok());

    // Send a 12-command pipeline spanning String, Hash, List, Set, and ZSet.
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

    let mut replies = Vec::with_capacity(12);
    for _ in 0..12 {
        replies.push(client.read_frame().await.unwrap());
    }
    assert_eq!(replies[0], RespValue::ok());
    assert_eq!(replies[1], RespValue::integer(11));
    assert_eq!(replies[2], RespValue::bulk("11"));
    assert_eq!(replies[3], RespValue::integer(2));
    assert_eq!(replies[4], RespValue::bulk("v2"));
    assert_eq!(replies[5], RespValue::integer(3));
    assert_eq!(
        replies[6],
        RespValue::Array(vec![
            RespValue::bulk("a"),
            RespValue::bulk("b"),
            RespValue::bulk("c"),
        ])
    );
    assert_eq!(replies[7], RespValue::integer(2));
    assert_eq!(replies[8], RespValue::integer(2));
    assert_eq!(replies[9], RespValue::integer(2));
    assert_eq!(replies[10], RespValue::bulk("2.5"));
    assert_eq!(replies[11], RespValue::integer(2));

    // Verify SCAN enumerates all 5 live keys across K >= 4 shards.
    let mut cursor = "0".to_owned();
    let mut found = Vec::new();
    loop {
        let scan_resp = client.cmd(&["SCAN", &cursor, "COUNT", "20"]).await;
        let RespValue::Array(parts) = scan_resp else {
            panic!("expected SCAN array, got {scan_resp:?}");
        };
        let RespValue::BulkString(next_cur) = &parts[0] else {
            panic!("expected cursor bulk string");
        };
        let RespValue::Array(keys) = &parts[1] else {
            panic!("expected keys array");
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

    // Short TTL key expires (`GET` returns Null) and `DEL` physically reclaims the expired row
    // while reporting `0` live keys deleted.
    assert_eq!(
        client.cmd(&["SET", "ttl:1", "ephemeral", "PX", "80"]).await,
        RespValue::ok()
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(client.cmd(&["GET", "ttl:1"]).await, RespValue::Null);
    assert_eq!(client.cmd(&["DEL", "ttl:1"]).await, RespValue::integer(0));

    // DEL removes all 5 keys and leaves 0 orphaned rows in `_gamja.kvstore.data`.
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
            &["s:1", "h:1", "l:1", "set:1", "z:1", "ttl:1"],
        ),
        0,
        "DEL + TTL expiry must leave 0 orphaned index or data rows across K >= 4 shards"
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_same_pod_and_cross_pod_pubsub_and_slow_subscriber_oom_guard() {
    let stack = LiveKvStoreStack::start().await;
    let authority = Arc::clone(&stack.id_authority);
    let allow_a = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:tenant-ps-a:cluster:default"}]}"#;
    let allow_b = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:tenant-ps-b:cluster:default"}]}"#;

    let (ak_a, sk_a) = mint_akia_key_in_ns(&authority, "tenant-ps-a", "ps-a", allow_a).await;
    let (ak_b, sk_b) = mint_akia_key_in_ns(&authority, "tenant-ps-b", "ps-b", allow_b).await;
    stack.create_cluster("tenant-ps-a", "default");
    stack.create_cluster("tenant-ps-b", "default");
    stack.sync_all_pods_authz();

    // 1. ZERO DDB polling while no subscribers exist on either pod.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(stack.pod_a.pubsub().active_poller_count().await, 0);
    assert_eq!(stack.pod_b.pubsub().active_poller_count().await, 0);
    assert_eq!(stack.pod_a.pubsub().ddb_poll_count(), 0);
    assert_eq!(stack.pod_b.pubsub().ddb_poll_count(), 0);

    let now = now_secs();
    let tok_a_on_a = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak_a,
        secret_key: &sk_a,
        session_token: None,
        epoch_secs: now,
        expires_secs: 900,
    });
    let tok_a_on_b = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak_a,
        secret_key: &sk_a,
        session_token: None,
        epoch_secs: now,
        expires_secs: 900,
    });
    let tok_b_on_b = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "default",
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak_b,
        secret_key: &sk_b,
        session_token: None,
        epoch_secs: now,
        expires_secs: 900,
    });

    // 2. Connect publisher + local subscriber on Pod A, remote RESP3 subscriber + tenant-b subscriber on Pod B.
    let mut pub_a = stack.connect_pod_a_tls().await;
    assert_eq!(
        pub_a.cmd(&["AUTH", "u", &tok_a_on_a]).await,
        RespValue::ok()
    );

    let mut local_sub_a = stack.connect_pod_a_tls().await;
    assert_eq!(
        local_sub_a.cmd(&["AUTH", "u", &tok_a_on_a]).await,
        RespValue::ok()
    );
    assert_eq!(
        local_sub_a.cmd(&["SUBSCRIBE", "news.tech"]).await,
        RespValue::Array(vec![
            RespValue::bulk("subscribe"),
            RespValue::bulk("news.tech"),
            RespValue::integer(1),
        ])
    );

    let mut remote_sub_b = stack.connect_pod_b_edge_mtls().await;
    let hello3 = remote_sub_b
        .cmd(&["HELLO", "3", "AUTH", "u", &tok_a_on_b])
        .await;
    assert!(matches!(hello3, RespValue::Map(_)));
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
        tenant_b_sub.cmd(&["AUTH", "u", &tok_b_on_b]).await,
        RespValue::ok()
    );
    let _ = tenant_b_sub.cmd(&["SUBSCRIBE", "news.tech"]).await;

    // 3. Publish on Pod A -> immediate local delivery on Pod A + cross-pod delivery on Pod B.
    assert_eq!(
        pub_a.cmd(&["PUBLISH", "news.tech", "rust-2024"]).await,
        RespValue::integer(1)
    );

    // Same-pod RESP2 array message.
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

    // Cross-pod RESP3 push frames (`message` + `pmessage`).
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

    // Zero duplicate local echo on Pod A after poll cycles.
    assert_eq!(
        local_sub_a
            .read_frame_timeout(Duration::from_millis(120))
            .await,
        None,
        "Pod A must not echo its own publish back to local subscribers"
    );

    // Zero cross-tenant leakage to tenant-b on Pod B.
    assert_eq!(
        tenant_b_sub
            .read_frame_timeout(Duration::from_millis(120))
            .await,
        None,
        "tenant-b must not receive tenant-a publishes"
    );

    // 4. Slow-subscriber OOM protection on Pod A (256 KiB byte cap with 32 KiB payloads):
    //    Slow subscriber stops reading while healthy subscriber keeps reading; slow subscriber is disconnected cleanly.
    let mut slow_sub = stack.connect_pod_a_tls().await;
    assert_eq!(
        slow_sub.cmd(&["AUTH", "u", &tok_a_on_a]).await,
        RespValue::ok()
    );
    let _ = slow_sub.cmd(&["SUBSCRIBE", "burst"]).await;

    let mut healthy_sub = stack.connect_pod_a_tls().await;
    assert_eq!(
        healthy_sub.cmd(&["AUTH", "u", &tok_a_on_a]).await,
        RespValue::ok()
    );
    let _ = healthy_sub.cmd(&["SUBSCRIBE", "burst"]).await;

    // Publish 32 KiB payloads in bursts while draining healthy_sub until slow_sub is evicted
    // (exceeding kernel loopback TCP buffer + 256 KiB per-subscriber queue cap).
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
    assert!(
        evicted,
        "slow subscriber must be evicted by broker so PUBLISH subscriber count drops to 1"
    );
    assert!(
        slow_sub.wait_eof(Duration::from_secs(2)).await,
        "slow subscriber exceeding 256 KiB outbound queue cap must be cleanly disconnected"
    );

    // Clean up all subscribers -> active pollers return to 0!
    let _ = local_sub_a.cmd(&["QUIT"]).await;
    let _ = healthy_sub.cmd(&["QUIT"]).await;
    let _ = remote_sub_b.cmd(&["QUIT"]).await;
    let _ = tenant_b_sub.cmd(&["QUIT"]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(stack.pod_a.pubsub().active_poller_count().await, 0);
    assert_eq!(stack.pod_b.pubsub().active_poller_count().await, 0);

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
    cfg.bind = "0.0.0.0:6379".parse().unwrap();
    assert!(cfg.validate().is_err());

    // Loopback Direct mode is permitted for local tests.
    cfg.bind = "127.0.0.1:6379".parse().unwrap();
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
