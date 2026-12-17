#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{
    tests::{
        DEFAULT_LABEL_MS, DEFAULT_NOW_MS, MockStreamCluster, StreamHandle, assert_error_type,
        build_authority_with_roles, build_stream_gateway, default_ctx, describe_stream,
        expected_view_images, get_iterator, get_records, issue_role_creds, item_with, list_streams,
        make_record, must_iterator, must_records, record_seqs, send_signed_stream_req,
        stream_schema,
    },
    *,
};
use crate::{
    coordinator_2pc::PartitionExecutor,
    error::DynamoErrorCode,
    gateway::gateway_backend::LiveTableBackend,
    test_support::{TestTablePort, impl_table_port, make_schema, split_dir},
};
use aws_sdk_dynamodbstreams::{
    Client as StreamsClient,
    config::{Credentials as AwsCredentials, Region},
    primitives::Blob,
    types::{
        AttributeValue as SdkAttrVal, OperationType, ShardIteratorType,
        StreamStatus as SdkStreamStatus, StreamViewType as SdkStreamViewType,
    },
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        http::{
            HttpClient as SmithyHttpClient, HttpConnector, HttpConnectorFuture,
            HttpConnectorSettings, SharedHttpConnector,
        },
        orchestrator::HttpRequest,
        result::ConnectorError,
        runtime_components::RuntimeComponents,
    },
    http::Response as SmithyResponse,
};
use bytes::Bytes;
use contracts::table::{
    AttributeValue, CdcEventKind, Item, MAX_ITEM_BYTES, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PartitionId, PartitionRange, PollCdcReq, PollCdcResp,
    StreamConsumerPort, StreamGeneration, StreamSpecification, StreamViewType, TableId, TableName,
    TableSchema, TableStreamRecord,
};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::time::Clock;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::{TcpListener, TcpStream};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    start_multiplex_tls,
};

// ---------------------------------------------------------------------------
// Finding 1: Region-scoped IAM & single ARN/iterator resolver
// ---------------------------------------------------------------------------

#[tokio::test]
async fn region_scoped_iam_and_single_resolver_enforcement() {
    let authority = build_authority_with_roles(
        &["root"],
        &[
            (
                "root",
                "eu-only-reader",
                "eu-only-streams",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"arn:gamja:table:eu-west-1:root:table/orders/stream/*"}]}"#,
            ),
            (
                "root",
                "us-only-reader",
                "us-only-streams",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"arn:gamja:table:us-east-1:root:table/orders/stream/*"}]}"#,
            ),
        ],
    )
    .await;

    let eu_creds = issue_role_creds(
        &authority,
        "arn:gamja:iam::root:role/eu-only-reader",
        "sub-eu",
    )
    .await;
    let us_creds = issue_role_creds(
        &authority,
        "arn:gamja:iam::root:role/us-only-reader",
        "sub-us",
    )
    .await;

    let cluster = MockStreamCluster::new_in_region("us-east-1");
    let stream = cluster.seed_stream(41, "orders", StreamViewType::NewAndOldImages, vec![1]);
    cluster.push_record(make_record(
        41,
        1,
        1,
        CdcEventKind::Insert,
        "o1",
        None,
        Some("v1"),
    ));
    let (app, clock, token_key) = build_stream_gateway(&cluster, &authority, DEFAULT_NOW_MS);
    let eu_arn = format_stream_arn("eu-west-1", "root", "orders", &stream.label);

    // 1. eu-only role cannot bypass region check with an eu-west-1 ARN -> ValidationException.
    let (st, body) = send_signed_stream_req(
        &app,
        "DescribeStream",
        &eu_creds,
        json!({ "StreamArn": eu_arn }),
    )
    .await;
    assert_error_type(st, &body, "ValidationException");

    // 2. eu-only role presenting the real us-east-1 ARN is denied by region-scoped IAM.
    let (st, body) = send_signed_stream_req(
        &app,
        "DescribeStream",
        &eu_creds,
        json!({ "StreamArn": stream.arn }),
    )
    .await;
    assert_error_type(st, &body, "AccessDeniedException");

    // 3. us-only role succeeds on us-east-1 DescribeStream, GetShardIterator, and GetRecords.
    let (st, desc) = send_signed_stream_req(
        &app,
        "DescribeStream",
        &us_creds,
        json!({ "StreamArn": stream.arn }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "desc failed: {desc}");

    let (st, iter_body) = send_signed_stream_req(
        &app,
        "GetShardIterator",
        &us_creds,
        json!({
            "StreamArn": stream.arn,
            "ShardId": stream.shard(1),
            "ShardIteratorType": "TRIM_HORIZON",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "get_shard_iterator failed: {iter_body}");
    let us_iter = iter_body["ShardIterator"].as_str().unwrap().to_owned();

    let (st, recs) = send_signed_stream_req(
        &app,
        "GetRecords",
        &us_creds,
        json!({ "ShardIterator": us_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "get_records failed: {recs}");
    assert_eq!(recs["Records"].as_array().unwrap().len(), 1);

    // 4. eu-only role calling GetRecords with us-east-1 iterator -> AccessDeniedException.
    let (st, denied_rec) = send_signed_stream_req(
        &app,
        "GetRecords",
        &eu_creds,
        json!({ "ShardIterator": us_iter }),
    )
    .await;
    assert_error_type(st, &denied_rec, "AccessDeniedException");

    // 5. MAC-valid ShardIterator minted for eu-west-1 is rejected with ValidationException.
    let eu_token = StreamIteratorToken {
        table_id: TableId(41),
        partition: PartitionId(1),
        label: stream.label.clone(),
        next_seq: 1,
        issued_ms: clock.now_ms(),
        table_name: "orders".to_owned(),
        namespace: "root".to_owned(),
        region: "eu-west-1".to_owned(),
    };
    let eu_iter = encode_iterator_token(&token_key, &eu_token).unwrap();
    let (st, wrong_iter) = send_signed_stream_req(
        &app,
        "GetRecords",
        &us_creds,
        json!({ "ShardIterator": eu_iter }),
    )
    .await;
    assert_error_type(st, &wrong_iter, "ValidationException");

    // 6. Unauthenticated request with wrong-region ARN fails authentication (no validation oracle).
    let raw = serde_json::to_vec(&json!({ "StreamArn": eu_arn })).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header("host", "localhost")
        .header("x-amz-target", "DynamoDBStreams_20120810.DescribeStream")
        .body(Full::new(Bytes::from(raw)))
        .unwrap();
    let resp = Arc::clone(&app).handle_http_body(req).await;
    let unauth_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let unauth_body: Value = serde_json::from_slice(&unauth_bytes).unwrap();
    assert!(
        !unauth_body["__type"]
            .as_str()
            .unwrap()
            .ends_with("#ValidationException"),
        "unauthenticated wrong-region request must not leak validation error: {unauth_body}"
    );
}

// ---------------------------------------------------------------------------
// Finding 2: Generation-scoped shard bounds & view-type persistence across
// disable/re-enable on tables emitting continuous internal (GSI/vector) CDC
// ---------------------------------------------------------------------------

#[test]
fn disable_and_reenable_stream_generations_across_ongoing_internal_cdc() {
    let sctx = default_ctx(1_712_750_600_000);
    let cluster = MockStreamCluster::new();
    // Table starts with no user stream enabled (only internal GSI/vector CDC).
    cluster.insert_table(make_schema(42, "items", false, 0, 0), vec![1]);

    let push = |seq, kind, pk, old_v, new_v| {
        cluster.push_record(make_record(42, 1, seq, kind, pk, old_v, new_v));
    };

    // Pre-enablement internal CDC (seqs 1, 2).
    push(1, CdcEventKind::Insert, "pre1", None, Some("v0"));
    push(2, CdcEventKind::Modify, "pre1", Some("v0"), Some("v1"));

    // Enable generation 1 with OLD_IMAGE (activation_seq = 3).
    let gen1 = StreamHandle::new("us-east-1", "items", format_stream_label(DEFAULT_LABEL_MS));
    cluster.enable_stream("items", StreamViewType::OldImage, DEFAULT_LABEL_MS);
    push(3, CdcEventKind::Modify, "k1", Some("old3"), Some("new3"));
    push(4, CdcEventKind::Remove, "k1", Some("old4"), None);

    // Disable generation 1 (closure_seq = 4). Ongoing GSI/vector CDC keeps advancing (seqs 5, 6).
    cluster.disable_stream("items");
    push(5, CdcEventKind::Insert, "gsi-only-5", None, Some("v5"));
    push(
        6,
        CdcEventKind::Modify,
        "gsi-only-5",
        Some("v5"),
        Some("v6"),
    );

    // Re-enable as generation 2 with NEW_IMAGE (activation_seq = 7).
    let gen2_ms = DEFAULT_NOW_MS;
    let gen2 = StreamHandle::new("us-east-1", "items", format_stream_label(gen2_ms));
    cluster.enable_stream("items", StreamViewType::NewImage, gen2_ms);
    push(7, CdcEventKind::Insert, "k7", None, Some("new7"));
    push(8, CdcEventKind::Modify, "k7", Some("new7"), Some("new8"));

    // ListStreams returns both retained generations.
    let listed = list_streams(cluster.as_ref(), &sctx, Some("items"));
    let labels: Vec<&str> = listed["Streams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["StreamLabel"].as_str().unwrap())
        .collect();
    assert_eq!(labels, vec![gen1.label.as_str(), gen2.label.as_str()]);

    // Generation 1 remains resolvable as DISABLED with original OLD_IMAGE view type and [3..=4] bounds.
    let d1 = describe_stream(cluster.as_ref(), &sctx, &gen1.arn);
    assert_eq!(d1["StreamDescription"]["StreamStatus"], "DISABLED");
    assert_eq!(d1["StreamDescription"]["StreamViewType"], "OLD_IMAGE");
    assert_eq!(
        d1["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["StartingSequenceNumber"],
        "000000000000000000003"
    );
    assert_eq!(
        d1["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["EndingSequenceNumber"],
        "000000000000000000004"
    );

    let it1 = must_iterator(
        cluster.as_ref(),
        &sctx,
        &gen1.arn,
        &gen1.shard(1),
        "TRIM_HORIZON",
        None,
    );
    let r1 = must_records(cluster.as_ref(), &sctx, &it1, None);
    assert!(
        r1.get("NextShardIterator").is_none(),
        "closed generation 1 must omit NextShardIterator once seq 4 is drained"
    );
    assert_eq!(
        record_seqs(&r1),
        vec!["000000000000000000003", "000000000000000000004"]
    );
    for rec in r1["Records"].as_array().unwrap() {
        assert!(rec["dynamodb"].get("OldImage").is_some());
        assert!(rec["dynamodb"].get("NewImage").is_none());
    }

    // Generation 1 rejects pre-activation seq 1 (TrimmedDataAccessException) and post-closure seq 6 (ValidationException).
    for (seq, expected) in [
        ("1", DynamoErrorCode::TrimmedDataAccessException),
        ("6", DynamoErrorCode::ValidationException),
    ] {
        assert_eq!(
            get_iterator(
                cluster.as_ref(),
                &sctx,
                &gen1.arn,
                &gen1.shard(1),
                "AT_SEQUENCE_NUMBER",
                Some(seq),
            )
            .unwrap_err()
            .code,
            expected
        );
    }

    // Generation 2 is ENABLED with NEW_IMAGE and starts strictly at activation_seq = 7.
    let d2 = describe_stream(cluster.as_ref(), &sctx, &gen2.arn);
    assert_eq!(d2["StreamDescription"]["StreamStatus"], "ENABLED");
    assert_eq!(d2["StreamDescription"]["StreamViewType"], "NEW_IMAGE");
    assert_eq!(
        d2["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["StartingSequenceNumber"],
        "000000000000000000007"
    );
    assert!(
        d2["StreamDescription"]["Shards"][0]["SequenceNumberRange"]
            .get("EndingSequenceNumber")
            .is_none()
    );

    let it2 = must_iterator(
        cluster.as_ref(),
        &sctx,
        &gen2.arn,
        &gen2.shard(1),
        "TRIM_HORIZON",
        None,
    );
    let r2 = must_records(cluster.as_ref(), &sctx, &it2, None);
    assert!(r2["NextShardIterator"].is_string());
    assert_eq!(
        record_seqs(&r2),
        vec!["000000000000000000007", "000000000000000000008"]
    );
    for rec in r2["Records"].as_array().unwrap() {
        assert!(rec["dynamodb"].get("NewImage").is_some());
        assert!(rec["dynamodb"].get("OldImage").is_none());
    }

    // Generation 2 rejects disabled-window internal CDC seq 6.
    assert_eq!(
        get_iterator(
            cluster.as_ref(),
            &sctx,
            &gen2.arn,
            &gen2.shard(1),
            "AT_SEQUENCE_NUMBER",
            Some("6"),
        )
        .unwrap_err()
        .code,
        DynamoErrorCode::TrimmedDataAccessException
    );
}

#[test]
fn list_and_describe_stream_agree_after_uneven_shard_pruning() {
    let sctx = default_ctx(DEFAULT_NOW_MS);
    let cluster = MockStreamCluster::new();
    let table_id = TableId(49);
    let stream = cluster.seed_stream(
        table_id.0,
        "uneven",
        StreamViewType::KeysOnly,
        vec![4, 3, 2, 1],
    );
    for partition in [2, 4] {
        cluster.push_record(make_record(
            table_id.0,
            partition,
            1,
            CdcEventKind::Insert,
            "kept",
            None,
            Some("v"),
        ));
    }
    cluster.disable_stream("uneven");
    for partition in [1, 3] {
        cluster.prune_closed_generations(table_id, PartitionId(partition));
    }

    let listed = list_streams(cluster.as_ref(), &sctx, Some("uneven"));
    assert_eq!(listed["Streams"].as_array().unwrap().len(), 1);
    assert_eq!(listed["Streams"][0]["StreamArn"], stream.arn);

    let first = handle_describe_stream(
        &json!({ "StreamArn": stream.arn, "Limit": 1 }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    let first = &first["StreamDescription"];
    let first_shard = stream.shard(2);
    assert_eq!(first["StreamStatus"], "DISABLED");
    assert_eq!(first["Shards"].as_array().unwrap().len(), 1);
    assert_eq!(first["Shards"][0]["ShardId"], first_shard);
    assert_eq!(first["LastEvaluatedShardId"], first_shard);

    let last = handle_describe_stream(
        &json!({ "StreamArn": stream.arn, "Limit": 1, "ExclusiveStartShardId": first_shard }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    let last = &last["StreamDescription"];
    assert_eq!(last["Shards"].as_array().unwrap().len(), 1);
    assert_eq!(last["Shards"][0]["ShardId"], stream.shard(4));
    assert!(last.get("LastEvaluatedShardId").is_none());
}

// ---------------------------------------------------------------------------
// Finding 3: Production Table RPC path with > 8 MiB backlog
// ---------------------------------------------------------------------------

struct RpcStreamFixturePort {
    schema: Mutex<TableSchema>,
    records: Vec<TableStreamRecord>,
    generations: Mutex<Vec<StreamGeneration>>,
    close_on_poll: Mutex<Option<u64>>,
}

impl TestTablePort for RpcStreamFixturePort {}
impl_table_port!(RpcStreamFixturePort, scan);

contracts::reject_vector_search!(RpcStreamFixturePort);

impl PartitionDirectoryPort for RpcStreamFixturePort {
    fn get_table_schema(&self, _: TableId) -> model::Result<TableSchema> {
        Ok(self.schema.lock().clone())
    }
    fn get_table_schema_by_name(&self, _: &TableName) -> model::Result<TableSchema> {
        Ok(self.schema.lock().clone())
    }
    fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
        Ok(split_dir(id, 1, &[]))
    }
    fn route_key(&self, id: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
        self.get_directory(id)?.locate(pk).cloned()
    }
}

impl StreamConsumerPort for RpcStreamFixturePort {
    fn poll_cdc(&self, req: &PollCdcReq) -> model::Result<PollCdcResp> {
        req.validate()?;
        let mut generations = self.generations.lock();
        let mut close_on_poll = self.close_on_poll.lock();
        if close_on_poll.is_some_and(|closure| req.after_sequence == closure - 1) {
            generations[0].enabled = false;
            generations[0].closure_seq = close_on_poll.take();
        }
        // The last in-generation record is visible before closure. Later internal
        // records become visible together with the closed generation metadata.
        let hwm = close_on_poll.unwrap_or_else(|| self.records.last().map_or(0, |r| r.sequence));
        let records = self
            .records
            .iter()
            .filter(|r| req.after_sequence < r.sequence && r.sequence <= hwm)
            .take(req.limit)
            .cloned()
            .collect();
        Ok(PollCdcResp {
            records,
            high_watermark: hwm,
            stream_generations: generations.clone(),
        })
    }
}

type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn test_mtls_pems() -> TestMtlsPems {
    let now = pki::now_secs();
    let (mat, ca) = pki::CaAuthority::generate("gw-table-streams-rpc-test", now).unwrap();
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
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
        (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
    };
    let (sc, sk) = issue(20, pki::PeerRole::Agent, "agent-rpc-1");
    let (cc, ck) = issue(21, pki::PeerRole::GatewayTable, "gw-table-rpc-1");
    (mat.cert_pem.into_bytes(), sc, sk, cc, ck)
}

#[test]
fn production_table_rpc_streams_over_eight_mib_backlog() {
    let label = format_stream_label(DEFAULT_LABEL_MS);
    let schema = stream_schema(50, "heavy", StreamViewType::KeysOnly, DEFAULT_LABEL_MS);
    // 16 MODIFY records x (350 KiB old + 350 KiB new) = ~11.2 MiB > 8 MiB MAX_WIRE_FRAME_BYTES.
    let big_old = "a".repeat(350 * 1024);
    let big_new = "b".repeat(350 * 1024);
    let records: Vec<TableStreamRecord> = (1..=16u64)
        .map(|seq| {
            make_record(
                50,
                1,
                seq,
                CdcEventKind::Modify,
                &format!("k{seq:02}"),
                Some(&big_old),
                Some(&big_new),
            )
        })
        .collect();

    let port = Arc::new(RpcStreamFixturePort {
        schema: Mutex::new(schema),
        records,
        close_on_poll: Mutex::new(None),
        generations: Mutex::new(vec![StreamGeneration {
            label_ms: DEFAULT_LABEL_MS,
            view_type: StreamViewType::KeysOnly,
            enabled: true,
            activation_seq: 1,
            closure_seq: None,
        }]),
    });

    let (ca, sc, sk, cc, ck) = test_mtls_pems();
    let srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port.clone()),
        ),
        &sc,
        &sk,
        &ca,
    )
    .unwrap();
    let pool = AgentPool::direct(
        AgentEndpoint::direct(srv.address()),
        AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
    )
    .unwrap();
    let backend = LiveTableBackend::with_cache_capacity(pool, None, 8, "us-east-1".into());

    // Sanity check: an unchunked poll_cdc(limit = 16) exceeds the production 8 MiB Table RPC frame limit.
    let raw_err = backend
        .stream_port_for_partition(TableId(50), PartitionId(1))
        .unwrap()
        .poll_cdc(&PollCdcReq {
            table_id: TableId(50),
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 16,
        })
        .unwrap_err();
    assert!(
        !raw_err.to_string().is_empty(),
        "expected Table RPC frame ceiling error on unchunked 11.2 MiB poll, got {raw_err:?}"
    );

    let sctx = default_ctx(DEFAULT_NOW_MS);
    let stream = StreamHandle::new("us-east-1", "heavy", label);
    let shard_id = stream.shard(1);

    // Mode A (KEYS_ONLY): bounded incremental RPC chunks drain all 16 records in one HTTP page without hitting 8 MiB.
    let iter = must_iterator(
        &backend,
        &sctx,
        &stream.arn,
        &shard_id,
        "TRIM_HORIZON",
        None,
    );
    let page = must_records(&backend, &sctx, &iter, Some(1000));
    assert_eq!(page["Records"].as_array().unwrap().len(), 16);
    assert!(logical_page_bytes(&page) <= MAX_GET_RECORDS_BYTES);

    // Mode B (NEW_AND_OLD_IMAGES): drains all 16 records within the logical page budget.
    {
        let mut s = port.schema.lock();
        s.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewAndOldImages),
            label_ms: DEFAULT_LABEL_MS,
        });
        port.generations.lock()[0].view_type = StreamViewType::NewAndOldImages;
    }
    backend.invalidate_table(TableId(50));

    let mut cur = must_iterator(
        &backend,
        &sctx,
        &stream.arn,
        &shard_id,
        "TRIM_HORIZON",
        None,
    );
    let mut collected = Vec::new();
    let mut pages = 0usize;
    while collected.len() < 16 {
        let resp = must_records(&backend, &sctx, &cur, Some(1000));
        let logical_bytes = logical_page_bytes(&resp);
        assert!(
            logical_bytes <= MAX_GET_RECORDS_BYTES,
            "page {pages} exceeded 1 MiB logical budget: {logical_bytes}"
        );
        let seqs = record_seqs(&resp);
        assert!(!seqs.is_empty());
        collected.extend(seqs.into_iter().map(str::to_owned));
        cur = resp["NextShardIterator"].as_str().unwrap().to_owned();
        pages += 1;
    }
    assert!(
        pages >= 16,
        "each ~700 KiB MODIFY fills more than half the logical page budget"
    );
    let expected: Vec<String> = (1..=16u64).map(|s| format!("{s:021}")).collect();
    assert_eq!(collected, expected);

    // Mode C: close the stream on the second backend poll. The second snapshot
    // includes retained seq 9 plus internal CDC from after the closure.
    port.generations.lock()[0].view_type = StreamViewType::KeysOnly;
    *port.close_on_poll.lock() = Some(9);
    let iterator = must_iterator(
        &backend,
        &sctx,
        &stream.arn,
        &shard_id,
        "TRIM_HORIZON",
        None,
    );
    let closed = must_records(&backend, &sctx, &iterator, None);
    assert_eq!(record_seqs(&closed), expected[..9]);
    assert!(closed.get("NextShardIterator").is_none());

    srv.shutdown().unwrap();
}

// ---------------------------------------------------------------------------
// Finding 4: 1 MiB logical page budget
// ---------------------------------------------------------------------------

fn logical_page_bytes(page: &Value) -> usize {
    page["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["dynamodb"]["SizeBytes"].as_u64().unwrap() as usize)
        .sum()
}

#[test]
fn get_records_returns_max_size_binary_and_nul_heavy_images_on_normal_pages() {
    let sctx = default_ctx(DEFAULT_NOW_MS);
    let pk = "blob-2";
    let payload_bytes = MAX_ITEM_BYTES - "pk".len() - pk.len() - "data".len();

    for (old, new) in [
        (
            AttributeValue::B(vec![0xAB; payload_bytes]),
            AttributeValue::B(vec![0xCD; payload_bytes]),
        ),
        (
            AttributeValue::S("\0".repeat(payload_bytes)),
            AttributeValue::S("\0".repeat(payload_bytes - 1) + "x"),
        ),
    ] {
        let cluster = MockStreamCluster::new();
        let stream = cluster.seed_stream(61, "blobs", StreamViewType::NewAndOldImages, vec![1]);
        let image = |payload| {
            Item::from([
                ("pk".to_owned(), AttributeValue::S(pk.to_owned())),
                ("data".to_owned(), payload),
            ])
        };
        let (old_image, new_image) = (image(old), image(new));
        cluster.push_record(make_record(
            61,
            1,
            1,
            CdcEventKind::Insert,
            "small-1",
            None,
            Some("ok"),
        ));
        let mut change = make_record(61, 1, 2, CdcEventKind::Modify, pk, None, None);
        change.old_image = Some(old_image.clone());
        change.new_image = Some(new_image.clone());
        cluster.push_record(change);
        cluster.push_record(make_record(
            61,
            1,
            3,
            CdcEventKind::Insert,
            "small-3",
            None,
            Some("ok"),
        ));

        let it = must_iterator(
            cluster.as_ref(),
            &sctx,
            &stream.arn,
            &stream.shard(1),
            "TRIM_HORIZON",
            None,
        );
        let first = must_records(cluster.as_ref(), &sctx, &it, Some(2));
        let records = first["Records"].as_array().unwrap();
        assert_eq!(
            record_seqs(&first),
            vec!["000000000000000000001", "000000000000000000002"]
        );
        assert_eq!(records[1]["eventName"], "MODIFY");
        let change = &records[1]["dynamodb"];
        assert_eq!(
            change["SizeBytes"],
            2 * MAX_ITEM_BYTES + "pk".len() + pk.len()
        );
        assert_eq!(
            crate::dynamo::decode_item(&change["OldImage"]).unwrap(),
            old_image
        );
        assert_eq!(
            crate::dynamo::decode_item(&change["NewImage"]).unwrap(),
            new_image
        );
        assert!(logical_page_bytes(&first) <= MAX_GET_RECORDS_BYTES);
        assert!(serde_json::to_vec(&first).unwrap().len() > MAX_GET_RECORDS_BYTES);

        let next = must_records(
            cluster.as_ref(),
            &sctx,
            first["NextShardIterator"].as_str().unwrap(),
            None,
        );
        assert_eq!(record_seqs(&next), vec!["000000000000000000003"]);
    }
}

#[test]
fn get_records_fills_the_logical_budget_and_resumes_at_the_first_overflowing_record() {
    let sctx = default_ctx(DEFAULT_NOW_MS);
    let cluster = MockStreamCluster::new();
    let stream = cluster.seed_stream(62, "edge", StreamViewType::NewImage, vec![1]);

    let per_record = MAX_GET_RECORDS_BYTES / 3;
    let record_sizes = [
        per_record,
        per_record,
        MAX_GET_RECORDS_BYTES - 2 * per_record,
        32,
    ];
    for (index, size) in record_sizes.into_iter().enumerate() {
        let seq = index as u64 + 1;
        let pk = format!("k{seq}");
        let mut record = make_record(62, 1, seq, CdcEventKind::Insert, &pk, None, None);
        // Keys and NewImage each contain the key. The image also has the list name and
        // the four logical bytes charged for the list itself by the shared validator.
        let fixed_bytes = 2 * ("pk".len() + pk.len()) + "list".len() + 4;
        record.new_image = Some(Item::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            (
                "list".to_owned(),
                AttributeValue::L(vec![AttributeValue::S("z".repeat(size - fixed_bytes))]),
            ),
        ]));
        cluster.push_record(record);
    }

    let it = must_iterator(
        cluster.as_ref(),
        &sctx,
        &stream.arn,
        &stream.shard(1),
        "TRIM_HORIZON",
        None,
    );
    let first = must_records(cluster.as_ref(), &sctx, &it, None);
    let records = first["Records"].as_array().unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(logical_page_bytes(&first), MAX_GET_RECORDS_BYTES);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record["dynamodb"]["SequenceNumber"],
            format!("{:021}", index + 1)
        );
        assert_eq!(record["dynamodb"]["SizeBytes"], record_sizes[index]);
    }

    let next = must_records(
        cluster.as_ref(),
        &sctx,
        first["NextShardIterator"].as_str().unwrap(),
        None,
    );
    assert_eq!(record_seqs(&next), vec!["000000000000000000004"]);
    assert_eq!(logical_page_bytes(&next), record_sizes[3]);
}

// ---------------------------------------------------------------------------
// Finding 5: Interior retention hole detection
// ---------------------------------------------------------------------------

#[test]
fn get_records_chains_across_existing_holes_and_rejects_stale_positions() {
    let sctx = default_ctx(DEFAULT_NOW_MS);
    let cluster = MockStreamCluster::new();
    let stream = cluster.seed_stream(60, "holes", StreamViewType::NewImage, vec![1]);
    let shard = stream.shard(1);
    cluster.push_inserts(60, 1, 1..=5, "v");
    // Simulate interior retention hole at seq 3: retained sequences are [1, 2, 4, 5].
    cluster.delete_sequence(TableId(60), PartitionId(1), 3);

    // AT_SEQUENCE_NUMBER(3) and AFTER_SEQUENCE_NUMBER(2) target the missing hole -> TrimmedDataAccessException.
    for (kind, seq) in [("AT_SEQUENCE_NUMBER", "3"), ("AFTER_SEQUENCE_NUMBER", "2")] {
        assert_eq!(
            get_iterator(
                cluster.as_ref(),
                &sctx,
                &stream.arn,
                &shard,
                kind,
                Some(seq),
            )
            .unwrap_err()
            .code,
            DynamoErrorCode::TrimmedDataAccessException
        );
    }

    let initial = must_iterator(
        cluster.as_ref(),
        &sctx,
        &stream.arn,
        &shard,
        "TRIM_HORIZON",
        None,
    );
    let first = must_records(cluster.as_ref(), &sctx, &initial, Some(2));
    let next_iter = first["NextShardIterator"].as_str().unwrap();
    let next = must_records(cluster.as_ref(), &sctx, next_iter, Some(2));
    assert_eq!(
        record_seqs(&first),
        ["000000000000000000001", "000000000000000000002"]
    );
    assert_eq!(
        record_seqs(&next),
        ["000000000000000000004", "000000000000000000005"]
    );

    // Sequence 4 was retained when its iterator was issued. Trimming it afterwards
    // still surfaces an explicit error when the caller tries to resume there.
    cluster.delete_sequence(TableId(60), PartitionId(1), 4);
    let stale = get_records(cluster.as_ref(), &sctx, next_iter, None).unwrap_err();
    assert_eq!(stale.code, DynamoErrorCode::TrimmedDataAccessException);
}

// ---------------------------------------------------------------------------
// Finding 6: Real aws-sdk-dynamodbstreams client over live HTTP/1.1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HyperLocalHttpClient;

impl HttpConnector for HyperLocalHttpClient {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        HttpConnectorFuture::new(async move {
            let http_req = request.try_into_http1x().map_err(|err| {
                ConnectorError::other(
                    BoxError::from(format!("http1x convert failed: {err}")),
                    None,
                )
            })?;
            let host = http_req
                .uri()
                .host()
                .ok_or_else(|| ConnectorError::other(BoxError::from("missing host"), None))?
                .to_owned();
            let port = http_req.uri().port_u16().unwrap_or(80);
            let stream = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| ConnectorError::io(Box::new(e)))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| ConnectorError::io(Box::new(e)))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let (parts, body) = http_req.into_parts();
            let raw_bytes = body.bytes().unwrap_or(&[]).to_vec();
            let path_and_query = parts
                .uri
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .to_owned();
            let mut builder = Request::builder().method(parts.method).uri(path_and_query);
            for (name, value) in &parts.headers {
                builder = builder.header(name, value);
            }
            if !parts.headers.contains_key(http::header::HOST) {
                builder = builder.header(http::header::HOST, format!("{host}:{port}"));
            }
            let wire_req = builder
                .body(Full::new(Bytes::from(raw_bytes)))
                .map_err(|e| ConnectorError::other(Box::new(e), None))?;

            let resp = sender
                .send_request(wire_req)
                .await
                .map_err(|e| ConnectorError::io(Box::new(e)))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let resp_bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| ConnectorError::io(Box::new(e)))?
                .to_bytes();

            let mut out = http::Response::builder().status(status);
            for (name, value) in &headers {
                out = out.header(name, value);
            }
            fn body_from_bytes<B: From<Bytes>>(_: &B, data: Bytes) -> B {
                B::from(data)
            }
            let http_resp = out
                .body(body_from_bytes(&body, resp_bytes))
                .map_err(|e| ConnectorError::other(Box::new(e), None))?;
            SmithyResponse::try_from(http_resp).map_err(|e| {
                ConnectorError::other(
                    BoxError::from(format!("response convert failed: {e}")),
                    None,
                )
            })
        })
    }
}

impl SmithyHttpClient for HyperLocalHttpClient {
    fn http_connector(
        &self,
        _settings: &HttpConnectorSettings,
        _components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(self.clone())
    }
}

#[tokio::test]
async fn real_aws_sdk_dynamodbstreams_reads_ordered_events_across_all_view_types() {
    let authority = build_authority_with_roles(
        &["root"],
        &[(
            "root",
            "sdk-reader",
            "sdk-all",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#,
        )],
    )
    .await;
    let creds =
        issue_role_creds(&authority, "arn:gamja:iam::root:role/sdk-reader", "sub-sdk").await;

    let cluster = MockStreamCluster::new_in_region("us-east-1");
    let cases = [
        (
            "sdk_keys_only",
            71u64,
            StreamViewType::KeysOnly,
            SdkStreamViewType::KeysOnly,
        ),
        (
            "sdk_new_image",
            72u64,
            StreamViewType::NewImage,
            SdkStreamViewType::NewImage,
        ),
        (
            "sdk_old_image",
            73u64,
            StreamViewType::OldImage,
            SdkStreamViewType::OldImage,
        ),
        (
            "sdk_both_images",
            74u64,
            StreamViewType::NewAndOldImages,
            SdkStreamViewType::NewAndOldImages,
        ),
    ];

    let raw_v1 = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let raw_v2 = vec![0xCA, 0xFE];
    for &(name, tid, vt, _) in &cases {
        cluster.seed_stream(tid, name, vt, vec![1]);
        let mut ins = item_with("k1", "v1");
        ins.insert("raw".to_owned(), AttributeValue::B(raw_v1.clone()));
        let mut upd = item_with("k1", "v2");
        upd.insert("raw".to_owned(), AttributeValue::B(raw_v2.clone()));
        cluster.push_crud(tid, 1, "k1", ins, upd);
    }

    let (app, _clock, _) = build_stream_gateway(&cluster, &authority, DEFAULT_NOW_MS);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            let app_conn = Arc::clone(&app);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let app_req = Arc::clone(&app_conn);
                    async move { Ok::<_, std::convert::Infallible>(app_req.handle_http_body(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let aws_cfg = aws_sdk_dynamodbstreams::Config::builder()
        .behavior_version_latest()
        .region(Region::new("us-east-1"))
        .endpoint_url(format!("http://{addr}"))
        .credentials_provider(AwsCredentials::new(
            creds.access_key_id,
            creds.secret_access_key.expose_secret().to_owned(),
            Some(creds.session_token),
            None,
            "gamja-streams-test",
        ))
        .http_client(HyperLocalHttpClient)
        .build();
    let client = StreamsClient::from_conf(aws_cfg);

    for (name, _, view_type, expected_sdk_vt) in cases {
        let listed = client.list_streams().table_name(name).send().await.unwrap();
        let streams = listed.streams();
        assert_eq!(streams.len(), 1);
        let stream_arn = streams[0].stream_arn().unwrap();

        let described = client
            .describe_stream()
            .stream_arn(stream_arn)
            .send()
            .await
            .unwrap();
        let desc = described.stream_description().unwrap();
        assert_eq!(desc.stream_status(), Some(&SdkStreamStatus::Enabled));
        assert_eq!(desc.stream_view_type(), Some(&expected_sdk_vt));
        let shard_id = desc.shards()[0].shard_id().unwrap();

        let iter_out = client
            .get_shard_iterator()
            .stream_arn(stream_arn)
            .shard_id(shard_id)
            .shard_iterator_type(ShardIteratorType::TrimHorizon)
            .send()
            .await
            .unwrap();
        let recs_out = client
            .get_records()
            .shard_iterator(iter_out.shard_iterator().unwrap())
            .send()
            .await
            .unwrap();
        assert!(recs_out.next_shard_iterator().is_some());

        let records = recs_out.records();
        let ops: Vec<&OperationType> = records.iter().filter_map(|r| r.event_name()).collect();
        assert_eq!(
            ops,
            vec![
                &OperationType::Insert,
                &OperationType::Modify,
                &OperationType::Remove,
            ]
        );

        let expected_old_raw = [None, Some(&raw_v1), Some(&raw_v2)];
        let expected_new_raw = [Some(&raw_v1), Some(&raw_v2), None];
        for (idx, rec) in records.iter().enumerate() {
            let ddb = rec.dynamodb().unwrap();
            assert_eq!(
                ddb.sequence_number(),
                Some(format!("{:021}", idx + 1).as_str())
            );
            assert_eq!(
                ddb.keys().unwrap().get("pk"),
                Some(&SdkAttrVal::S("k1".to_owned()))
            );
            let (want_old, want_new) = expected_view_images(view_type, idx);
            assert_eq!(ddb.old_image().is_some(), want_old);
            assert_eq!(ddb.new_image().is_some(), want_new);
            if want_old {
                assert_eq!(
                    ddb.old_image().unwrap().get("raw"),
                    Some(&SdkAttrVal::B(Blob::new(
                        expected_old_raw[idx].unwrap().clone()
                    )))
                );
            }
            if want_new {
                assert_eq!(
                    ddb.new_image().unwrap().get("raw"),
                    Some(&SdkAttrVal::B(Blob::new(
                        expected_new_raw[idx].unwrap().clone()
                    )))
                );
            }
        }
    }

    server_task.abort();
}

#[test]
fn iterator_positions_round_trip_across_closure() {
    let ctx = default_ctx(1_712_750_600_000);
    let cluster = MockStreamCluster::new();
    cluster.insert_table(make_schema(42, "items", false, 0, 0), vec![1, 2, 3, 4]);
    let ms = ctx.now_ms - 1000;
    let stream = StreamHandle::new("us-east-1", "items", format_stream_label(ms));
    cluster.enable_stream("items", StreamViewType::OldImage, ms);

    let iterator = |partition: u64, kind: &str, seq: Option<&str>| {
        get_iterator(
            cluster.as_ref(),
            &ctx,
            &stream.arn,
            &stream.shard(partition),
            kind,
            seq,
        )
        .unwrap()
    };
    let read = |it: &Value| {
        must_records(
            cluster.as_ref(),
            &ctx,
            it["ShardIterator"].as_str().unwrap(),
            None,
        )
    };

    let latest = iterator(1, "LATEST", None);
    cluster.push_inserts(42, 1, 1..=2, "v");
    for it in [
        latest,
        iterator(1, "TRIM_HORIZON", None),
        iterator(1, "AT_SEQUENCE_NUMBER", Some("1")),
        iterator(1, "AFTER_SEQUENCE_NUMBER", Some("1")),
    ] {
        assert!(it["SequenceNumber"].is_string());
        assert_eq!(
            it["SequenceNumber"],
            read(&it)["Records"][0]["dynamodb"]["SequenceNumber"]
        );
    }
    let ends = [iterator(1, "LATEST", None), iterator(2, "LATEST", None)];
    cluster.disable_stream("items");
    for (partition, end) in [1, 2].into_iter().zip(ends) {
        let resumed = iterator(
            partition,
            "AT_SEQUENCE_NUMBER",
            end["SequenceNumber"].as_str(),
        );
        assert_eq!(read(&resumed), json!({ "Records": [] }));
    }
}
