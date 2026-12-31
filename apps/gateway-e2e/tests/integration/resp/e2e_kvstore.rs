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
    std::thread::scope(|s| {
        s.spawn(|| kvstore_generation::drain(&stack.agent, id))
            .join()
            .unwrap()
    })
    .unwrap();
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

    // 8. Control API wire parity (native, AWS JSON, Query XML), escaping, paging & denial guards.
    let edge = gateway_kit::http::ClusterTlsReloader::new()
        .install_material(&stack.edge_cert_pem, &stack.edge_key_pem, &stack.ca_pem)
        .unwrap();
    let rw_pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:*","Resource":"*"}]}"#;
    let (cw_ak, cw_sk) = mint_akia_key_in_ns(&authority, "tenant-a", "kv-cw", rw_pol).await;
    stack.sync_all_pods_authz();
    let s = async |ok: bool, spec: &str, body: &str| {
        use gateway_kit::http::test_support as ts;
        let (k, sk) = if ok { (&cw_ak, &cw_sk) } else { (&ak_a, &sk_a) };
        let (svc, m, p, t, ct) = match spec.split_once(' ') {
            Some((v, path)) => ("kvstore", v, path, "".into(), "application/json"),
            None if spec.is_empty() => (
                "elasticache",
                "POST",
                "/",
                "".into(),
                "application/x-www-form-urlencoded",
            ),
            None => (
                "elasticache",
                "POST",
                "/",
                format!("AmazonElastiCache.{spec}"),
                "application/x-amz-json-1.1",
            ),
        };
        let mut h = vec![("content-type", ct)];
        if !t.is_empty() {
            h.push(("x-amz-target", t.as_str()));
        }
        let sc = ts::SignedCall {
            method: m.parse().unwrap(),
            path: p,
            service: svc,
            region: "us-east-1",
            headers: &h,
            body: body.as_bytes(),
        };
        let addr = stack.pod_a.api_addr();
        let mut req = ts::signed_h2_request(addr.port(), k, sk, &sc);
        let rid = ts::attach_edge_request_id(&mut req);
        let r = ts::h2_send(&edge, addr, req).await;
        assert_eq!(r.headers()["x-amzn-requestid"], rid.as_str());
        (
            rid,
            r.status().as_u16(),
            String::from_utf8(r.body().to_vec()).unwrap(),
        )
    };
    let (cat, cl) = (stack.catalog(), "POST /v1/kvstore/clusters");
    assert_eq!(s(false, cl, r#"{"cluster_id":"d"}"#).await.1, 403);
    assert!(cat.get_cluster("tenant-a", "d").unwrap().is_none());
    let b1 = r#"{"cluster_id":"c1","tls_enabled":true}"#;
    let (_, st, b) = s(true, cl, b1).await;
    let c1: serde_json::Value = serde_json::from_str(&b).unwrap();
    let (h, p) = (
        c1["endpoint_host"].as_str().unwrap(),
        c1["endpoint_port"].as_u64().unwrap(),
    );
    let t = c1["created_at_secs"].as_u64().unwrap();
    assert_eq!(st, 201);
    assert_eq!(s(true, cl, r#"{"cluster_id":"c1"}"#).await.1, 409);
    let patch = "PATCH /v1/kvstore/clusters/c1";
    assert_eq!(s(true, patch, r#"{"tls_enabled":false}"#).await.1, 200);
    assert_eq!(s(true, cl, r#"{"cluster_id":"c2"}"#).await.1, 201);
    let j = format!(
        r#"{{"CacheClusters":[{{"ARN":"arn:aws:elasticache:us-east-1:tenant-a:cluster:c1","CacheClusterCreateTime":{t},"CacheClusterId":"c1","CacheClusterStatus":"available","CacheNodeType":"cache.gamja.serverless","CacheNodes":[{{"CacheNodeId":"0001","CacheNodeStatus":"available","Endpoint":{{"Address":"{h}","Port":{p}}}}}],"ConfigurationEndpoint":{{"Address":"{h}","Port":{p}}},"Engine":"valkey","NumCacheNodes":1,"TransitEncryptionEnabled":false}}],"Marker":"c1"}}"#
    );
    let d_op = "DescribeCacheClusters";
    assert_eq!(s(true, d_op, r#"{"MaxRecords":1}"#).await.2, j);
    let q = "Action=DescribeCacheClusters&Version=2015-02-02&MaxRecords=1";
    let (rid, st, body) = s(true, "", q).await;
    let x = format!(
        r#"<DescribeCacheClustersResponse xmlns="http://elasticache.amazonaws.com/doc/2015-02-02/"><DescribeCacheClustersResult><Marker>c1</Marker><CacheClusters><CacheCluster><ARN>arn:aws:elasticache:us-east-1:tenant-a:cluster:c1</ARN><CacheClusterId>c1</CacheClusterId><CacheClusterStatus>available</CacheClusterStatus><Engine>valkey</Engine><CacheNodeType>cache.gamja.serverless</CacheNodeType><NumCacheNodes>1</NumCacheNodes><TransitEncryptionEnabled>false</TransitEncryptionEnabled><CacheClusterCreateTime>{t}</CacheClusterCreateTime><ConfigurationEndpoint><Address>{h}</Address><Port>{p}</Port></ConfigurationEndpoint><CacheNodes><CacheNode><CacheNodeId>0001</CacheNodeId><CacheNodeStatus>available</CacheNodeStatus><Endpoint><Address>{h}</Address><Port>{p}</Port></Endpoint></CacheNode></CacheNodes></CacheCluster></CacheClusters></DescribeCacheClustersResult><ResponseMetadata><RequestId>{rid}</RequestId></ResponseMetadata></DescribeCacheClustersResponse>"#
    );
    assert_eq!((st, body), (200, x));
    let tb = r#"{"ResourceName":"arn:aws:elasticache:us-east-1:tenant-a:cluster:c1","Tags":[{"Key":"k&<>\"","Value":"v'\"\\&<>"}]}"#;
    let wt = r#"{"TagList":[{"Key":"k&<>\"","Value":"v'\"\\&<>"}]}"#;
    assert_eq!(s(true, "AddTagsToResource", tb).await.2, wt);
    let qt = "Action=ListTagsForResource&ResourceName=arn%3Aaws%3Aelasticache%3Aus-east-1%3Atenant-a%3Acluster%3Ac1";
    let (rid, st, body) = s(true, "", qt).await;
    let xt = format!(
        r#"<ListTagsForResourceResponse xmlns="http://elasticache.amazonaws.com/doc/2015-02-02/"><ListTagsForResourceResult><TagList><Tag><Key>k&amp;&lt;&gt;&quot;</Key><Value>v&apos;&quot;\&amp;&lt;&gt;</Value></Tag></TagList></ListTagsForResourceResult><ResponseMetadata><RequestId>{rid}</RequestId></ResponseMetadata></ListTagsForResourceResponse>"#
    );
    assert_eq!((st, body), (200, xt));
    let (m_op, del_op) = ("ModifyCacheCluster", "DeleteCacheCluster");
    let mb = r#"{"CacheClusterId":"c1","Port":1}"#;
    assert_eq!(s(true, m_op, mb).await.1, 400);
    let xb = r#"{"CacheClusterId":"c1","Marker":"x"}"#;
    assert_eq!(s(true, d_op, xb).await.1, 400);
    let nb = r#"{"CacheClusterId":"missing"}"#;
    assert_eq!(s(true, d_op, nb).await.1, 404);
    let db = r#"{"CacheClusterId":"c1"}"#;
    assert_eq!(s(false, del_op, db).await.1, 403);
    assert!(cat.get_cluster("tenant-a", "c1").unwrap().is_some());
    stack.shutdown().await;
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

fn is_resp_error(v: &RespValue) -> bool {
    matches!(v, RespValue::SimpleError(_) | RespValue::BulkError(_))
}

#[tokio::test]
async fn e2e_preauth_budget_accounts_live_buffers_until_auth() {
    let budget_bytes = 3 * gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE;
    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.preauth_memory_budget_bytes = budget_bytes;
        cfg.handshake_timeout_seconds = 2;
    })
    .await;
    let tok = tenant_token(&stack, "tenant-preauth").await;
    let budget = Arc::clone(stack.pod_a.preauth_budget());
    assert_eq!(budget.used(), 0);
    let opened = std::time::Instant::now();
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
    crate::stack_support::wait_until(
        Duration::from_secs(10),
        Duration::from_millis(20),
        "closed session released",
        async || budget.used() == 2 * gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE,
    )
    .await;
    assert_eq!(c1.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
    assert_eq!(
        budget.used(),
        gamja_gateway::kvstore::PREAUTH_MIN_CONN_CHARGE
    );
    assert_eq!(c1.cmd(&["SET", "after-auth", "1"]).await, RespValue::ok());
    let (mut closed, mut last_pong) = (false, opened);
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
        last_pong = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(closed, "pre-auth session must close at auth deadline");
    assert!(last_pong - opened >= Duration::from_millis(1_500));
    crate::stack_support::wait_until(
        Duration::from_secs(10),
        Duration::from_millis(20),
        "all pre-auth charges released",
        async || budget.used() == 0,
    )
    .await;
    assert_eq!(c1.cmd(&["GET", "after-auth"]).await, RespValue::bulk("1"));
    stack.shutdown().await;
}
