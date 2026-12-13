//! Exercise the real signed gateway and Agent without coupling either binary to the other.
#[cfg(test)]
#[path = "../../../apps/agent/tests/integration/k4_storage.rs"]
mod k4_storage;
#[cfg(test)]
#[path = "../../../apps/agent/tests/integration/outbox_fixture.rs"]
mod outbox_fixture;

use contracts::{
    containers::{Directory, Kind as ContainerKind},
    table::PlatformTableClient,
};
use gamja_agent::AgentNode;
use model::Result;
use outbox_fixture::*;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

async fn wait_until(timeout: Duration, mut ready: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(timeout, async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_s3_publications_deliver_configured_function_events() -> Result<()> {
    use contracts::{
        agent::{AgentAdmin, OnlineGcRequest},
        slab::SlabPort,
    };
    use gamja_gw_s3::{S3GatewayConfig, S3GatewayNode};
    use gateway_kit::http::{
        PeerRole,
        test_support::{ClusterTestPki, SignedCall, h2_send, signed_h2_request},
    };
    use http::{Method, StatusCode};
    use k4_storage::{AGENT_ZERO_RESIDUAL_PREFIXES, assert_zero_residual_storage};

    let pki = ClusterTestPki::new();
    let ca = pki.ca_pem().as_bytes();
    let dir = tempfile::tempdir()?;
    let tls_dir = dir.path().join("agent-pki");
    let (cert, key) = pki.leaf(PeerRole::Agent, "s3evt-signed-gateway");
    transport::bootstrap::write_pki_files_atomic(&tls_dir, ca, cert.as_bytes(), key.as_bytes())?;
    let agent = AgentNode::start(k4_storage::agent_config(
        "s3evt-signed-gateway",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
        tls_dir.to_str().unwrap(),
    ))?;
    let node = &agent;
    assert_eq!(
        node.microstore_router().shards().len(),
        k4_storage::DEFAULT_TEST_SHARD_COUNT
    );
    let (cert, key) = pki.leaf(PeerRole::Console, "console-1");
    let catalog = transport::CatalogClient::with_tls(
        transport::ClientConfig::mtls(node.rpc_addr()),
        ca,
        cert.as_bytes(),
        key.as_bytes(),
    )?;
    let bucket = catalog.create(create_bucket_req("signed-events"))?;
    let (cert, key) = pki.leaf(PeerRole::Controller, "ctrl-1");
    let controller = transport::DirectPeerPool::new_mtls(ca, cert.as_bytes(), key.as_bytes())?;
    let platform = PlatformTableClient::from_unified(Arc::new(
        controller
            .table_client(node.rpc_addr(), Duration::from_secs(30))?
            .with_platform(),
    ));
    let password = "Event-Test-Admin-Password-1234!";
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080")?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password = Some(password.to_owned().into());
    let authority = auth::Authority::new(platform.clone(), auth_cfg).await?;
    let owner = authority.authz_store().record_bucket_owner(
        &bucket.name,
        "root",
        &format!("{}:{}", bucket.dataset, bucket.revision),
    )?;
    let admin = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            password.to_owned().into(),
        )
        .await?;
    let key = authority.create_static_key(
        &admin.cookie,
        &admin.csrf_token,
        auth::static_key::CreateStaticKeyRequest {
            name: "event-writer".into(),
            description: "S3 publication delivery".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}]}"#.into()),
            expires_at: None,
        },
    ).await?;
    let function_arn = "arn:gamja:function:us-east-1:root:function:from-s3";
    put_function_rule(
        &platform,
        node,
        &bucket.name,
        format!(
            "{}:{}:{}",
            bucket.dataset, bucket.revision, owner.generation
        ),
        function_arn,
        &[
            "s3:ObjectCreated:Copy",
            "s3:ObjectCreated:CompleteMultipartUpload",
            "s3:ObjectRemoved:Delete",
        ],
    )?;
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(invoker.clone()));

    let (s3_cert, s3_key) = pki.leaf(PeerRole::GatewayS3, "gw-s3-1");
    let gateway_pki = tempfile::tempdir()?;
    transport::bootstrap::write_pki_files_atomic(
        gateway_pki.path(),
        ca,
        s3_cert.as_bytes(),
        s3_key.as_bytes(),
    )?;
    let mut cfg = S3GatewayConfig::default();
    cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.base.metrics_bind = None;
    cfg.base.bootstrap = Some(transport::BootstrapSettings {
        agent_addr: Some(node.rpc_addr().to_string()),
        tls_dir: Some(gateway_pki.path().to_path_buf()),
        ..Default::default()
    });
    cfg.access.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.access.auth.allow_insecure_loopback = true;
    let gateway = S3GatewayNode::start(cfg).await?;
    let addr = gateway.s3_addr();
    let tls = pki.slot(PeerRole::Edge, "edge-1");
    let call = |method, path: &str, headers: &[(&str, &str)], body: &[u8]| {
        let req = signed_h2_request(
            addr.port(),
            &key.access_key,
            key.secret_access_key.expose_secret(),
            &SignedCall {
                method,
                path,
                service: "s3",
                region: "us-east-1",
                headers,
                body,
            },
        );
        h2_send(&tls, addr, req)
    };

    for object in [
        "source",
        "single",
        "quiet-a",
        "quiet-b",
        "verbose-a",
        "verbose-b",
    ] {
        let res = call(
            Method::PUT,
            &format!("/signed-events/{object}"),
            &[],
            b"data",
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK, "{res:?}");
    }
    let copy = call(
        Method::PUT,
        "/signed-events/copy",
        &[("x-amz-copy-source", "/signed-events/source")],
        b"",
    )
    .await;
    assert_eq!(copy.status(), StatusCode::OK, "{copy:?}");
    let mpu = "/signed-events/multipart";
    let init = call(Method::POST, &format!("{mpu}?uploads="), &[], b"").await;
    assert_eq!(init.status(), StatusCode::OK, "{init:?}");
    let xml = std::str::from_utf8(init.body()).unwrap();
    let id = xml
        .split_once("<UploadId>")
        .unwrap()
        .1
        .split_once("</UploadId>")
        .unwrap()
        .0;
    let part = call(
        Method::PUT,
        &format!("{mpu}?partNumber=1&uploadId={id}"),
        &[],
        b"part-data",
    )
    .await;
    assert_eq!(part.status(), StatusCode::OK, "{part:?}");
    let tag = part.headers()[http::header::ETAG].to_str().unwrap();
    let complete = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{tag}</ETag></Part></CompleteMultipartUpload>"
    );
    let completed = call(
        Method::POST,
        &format!("{mpu}?uploadId={id}"),
        &[],
        complete.as_bytes(),
    )
    .await;
    assert_eq!(completed.status(), StatusCode::OK, "{completed:?}");

    let single = call(Method::DELETE, "/signed-events/single", &[], b"").await;
    assert_eq!(single.status(), StatusCode::NO_CONTENT, "{single:?}");
    for (quiet, prefix) in [(true, "quiet"), (false, "verbose")] {
        let xml = format!(
            "<Delete><Quiet>{quiet}</Quiet><Object><Key>{prefix}-a</Key></Object><Object><Key>{prefix}-b</Key></Object></Delete>"
        );
        let deleted = call(Method::POST, "/signed-events?delete=", &[], xml.as_bytes()).await;
        assert_eq!(deleted.status(), StatusCode::OK, "{deleted:?}");
        let xml = std::str::from_utf8(deleted.body()).unwrap();
        assert!(!xml.contains("<Error>"), "{xml}");
        assert_eq!(xml.matches("<Deleted>").count(), if quiet { 0 } else { 2 });
    }

    assert!(
        wait_until(Duration::from_secs(10), || {
            invoker.snapshot().len() >= 7 && count_s3_event_keys_all_shards(node).ok() == Some(0)
        })
        .await,
        "deliveries: {:?}",
        invoker.snapshot()
    );
    let events: BTreeMap<_, _> = invoker
        .snapshot()
        .into_iter()
        .map(|invocation| {
            assert_eq!(invocation.source_account.as_deref(), Some("root"));
            assert_eq!(invocation.function_arn, function_arn);
            let payload: serde_json::Value =
                serde_json::from_str(&invocation.payload_json).unwrap();
            let record = &payload["Records"][0];
            (
                record["s3"]["object"]["key"].as_str().unwrap().to_owned(),
                record["eventName"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(invoker.snapshot().len(), 7);
    assert_eq!(dispatcher.metrics().snapshot().rejected_function, 0);
    assert_eq!(events["copy"], "ObjectCreated:Copy");
    assert_eq!(events["multipart"], "ObjectCreated:CompleteMultipartUpload");
    for key in ["single", "quiet-a", "quiet-b", "verbose-a", "verbose-b"] {
        assert_eq!(events[key], "ObjectRemoved:Delete");
    }
    for key in ["source", "copy", "multipart"] {
        let deleted = call(Method::DELETE, &format!("/signed-events/{key}"), &[], b"").await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT, "{deleted:?}");
    }
    assert!(
        wait_until(Duration::from_secs(10), || {
            invoker.snapshot().len() == 10 && count_s3_event_keys_all_shards(node).ok() == Some(0)
        })
        .await
    );
    gateway.shutdown().await?;
    catalog.delete(ContainerKind::Bucket, &bucket.name, bucket.revision)?;
    node.retire_pending_datasets(256)?;
    controller
        .agent_client(node.rpc_addr(), Duration::from_secs(30))?
        .trigger_online_gc(OnlineGcRequest::default())?;
    node.slab_fabric().seal_active_slab()?;
    node.slab_fabric().compact()?;
    assert_zero_residual_storage(node, AGENT_ZERO_RESIDUAL_PREFIXES)?;
    agent.shutdown()
}
