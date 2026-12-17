#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{token::ITERATOR_TTL_MS, *};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sign_v4},
    coordinator_2pc::PartitionExecutor,
    error::DynamoErrorCode,
    gateway::{GatewayApp, GatewayLimits, GatewayRuntimeConfig},
    mapper::TableControlPlane,
    test_support::make_schema,
    vector::VectorGatewayBackend,
};
use auth::{
    Authority, Config as AuthConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    sts::VerifiedWebIdentityInput,
};
use bytes::Bytes;
use contracts::{
    table::{
        AttributeValue, CdcEventKind, Item, KeyScalar, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PlatformTableClient, PollCdcReq, PollCdcResp, StreamConsumerPort,
        StreamGeneration, StreamSpecification, StreamViewType, TableId, TableKey, TablePort,
        TableSchema, TableSchemaUpdate, TableStreamRecord, VectorSearchPort,
    },
    test_support::MemTable,
};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use model::time::Clock;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};
use zeroize::Zeroizing;

pub(super) use model::time::ManualClock;

pub(super) struct PartitionCdcLog {
    pub(super) records: Vec<TableStreamRecord>,
    pub(super) high_watermark: u64,
    pub(super) generations: Vec<StreamGeneration>,
}

struct MockStreamPort {
    logs: Arc<Mutex<BTreeMap<(TableId, PartitionId), PartitionCdcLog>>>,
}

impl StreamConsumerPort for MockStreamPort {
    fn poll_cdc(&self, req: &PollCdcReq) -> model::Result<PollCdcResp> {
        req.validate()?;
        let guard = self.logs.lock();
        let Some(log) = guard.get(&(req.table_id, req.partition_id)) else {
            return Ok(PollCdcResp {
                records: Vec::new(),
                high_watermark: 0,
                stream_generations: Vec::new(),
            });
        };
        let records = log
            .records
            .iter()
            .filter(|r| r.sequence > req.after_sequence)
            .take(req.limit)
            .cloned()
            .collect();
        Ok(PollCdcResp {
            records,
            high_watermark: log.high_watermark,
            stream_generations: log.generations.clone(),
        })
    }
}

pub(super) struct MockStreamCluster {
    region: String,
    tables: Mutex<BTreeMap<String, (TableSchema, PartitionDirectorySnapshot)>>,
    logs: Arc<Mutex<BTreeMap<(TableId, PartitionId), PartitionCdcLog>>>,
}

impl MockStreamCluster {
    pub(super) fn new() -> Arc<Self> {
        Self::new_in_region("us-east-1")
    }

    pub(super) fn new_in_region(region: &str) -> Arc<Self> {
        Arc::new(Self {
            region: region.to_owned(),
            tables: Mutex::new(BTreeMap::new()),
            logs: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub(super) fn insert_table(&self, schema: TableSchema, partitions: Vec<u64>) {
        let table_id = schema.id;
        let initial_gen = schema
            .stream_specification
            .as_ref()
            .filter(|s| s.enabled)
            .and_then(|s| {
                s.view_type.map(|vt| StreamGeneration {
                    label_ms: s.label_ms,
                    view_type: vt,
                    enabled: true,
                    activation_seq: 1,
                    closure_seq: None,
                })
            });
        let dir = PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: partitions
                .iter()
                .map(|&p| PartitionRange {
                    id: PartitionId(p),
                    table_id,
                    start_key: Vec::new(),
                    end_key: None,
                    group_id: contracts::table::ReplicaGroupId([(p + 1) as u8; 16]),
                    epoch: 1,
                })
                .collect(),
        };
        if let Some(generation) = initial_gen {
            let mut logs = self.logs.lock();
            for p in partitions {
                logs.entry((table_id, PartitionId(p)))
                    .or_insert_with(|| PartitionCdcLog {
                        records: Vec::new(),
                        high_watermark: 0,
                        generations: vec![generation.clone()],
                    });
            }
        }
        self.tables
            .lock()
            .insert(schema.name.clone(), (schema, dir));
    }

    pub(super) fn push_record(&self, rec: TableStreamRecord) {
        let mut logs = self.logs.lock();
        let entry = logs
            .entry((rec.table_id, rec.partition_id))
            .or_insert_with(|| PartitionCdcLog {
                records: Vec::new(),
                high_watermark: 0,
                generations: Vec::new(),
            });
        entry.high_watermark = entry.high_watermark.max(rec.sequence);
        entry.records.push(rec);
    }

    pub(super) fn trim_before(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
        min_retained_seq: u64,
    ) {
        if let Some(entry) = self.logs.lock().get_mut(&(table_id, partition_id)) {
            entry.records.retain(|r| r.sequence >= min_retained_seq);
        }
    }

    pub(super) fn delete_sequence(&self, table_id: TableId, partition_id: PartitionId, seq: u64) {
        if let Some(entry) = self.logs.lock().get_mut(&(table_id, partition_id)) {
            entry.records.retain(|r| r.sequence != seq);
        }
    }

    pub(super) fn prune_closed_generations(&self, table_id: TableId, partition_id: PartitionId) {
        let mut logs = self.logs.lock();
        let log = logs.get_mut(&(table_id, partition_id)).unwrap();
        assert!(log.records.is_empty());
        log.generations.retain(|generation| generation.enabled);
    }

    pub(super) fn disable_stream(&self, table_name: &str) {
        let mut guard = self.tables.lock();
        let (schema, dir) = guard.get_mut(table_name).unwrap();
        let table_id = schema.id;
        let part_ids: Vec<PartitionId> = dir.partitions.iter().map(|p| p.id).collect();
        if let Some(spec) = schema.stream_specification.as_mut() {
            spec.enabled = false;
            spec.view_type = None;
        }
        let mut logs = self.logs.lock();
        for pid in part_ids {
            let entry = logs
                .entry((table_id, pid))
                .or_insert_with(|| PartitionCdcLog {
                    records: Vec::new(),
                    high_watermark: 0,
                    generations: Vec::new(),
                });
            let hwm = entry.high_watermark;
            for generation in &mut entry.generations {
                if generation.enabled {
                    generation.enabled = false;
                    generation.closure_seq = Some(hwm);
                }
            }
        }
    }

    pub(super) fn enable_stream(&self, table_name: &str, view_type: StreamViewType, label_ms: u64) {
        let mut guard = self.tables.lock();
        let (schema, dir) = guard.get_mut(table_name).unwrap();
        let table_id = schema.id;
        let part_ids: Vec<PartitionId> = dir.partitions.iter().map(|p| p.id).collect();
        schema.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(view_type),
            label_ms,
        });
        let mut logs = self.logs.lock();
        for pid in part_ids {
            let entry = logs
                .entry((table_id, pid))
                .or_insert_with(|| PartitionCdcLog {
                    records: Vec::new(),
                    high_watermark: 0,
                    generations: Vec::new(),
                });
            let hwm = entry.high_watermark;
            for generation in &mut entry.generations {
                if generation.enabled {
                    generation.enabled = false;
                    generation.closure_seq = Some(hwm);
                }
            }
            entry.generations.push(StreamGeneration {
                label_ms,
                view_type,
                enabled: true,
                activation_seq: hwm.saturating_add(1),
                closure_seq: None,
            });
        }
    }
}

impl TableControlPlane for MockStreamCluster {
    fn region(&self) -> &str {
        &self.region
    }
    fn update_table_schema(
        &self,
        _table_name: &str,
        _update: &TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
    fn create_table(&self, _req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError> {
        let guard = self.tables.lock();
        let (schema, dir) = guard
            .get(table_name)
            .ok_or_else(|| DynamoError::not_found(format!("table '{table_name}' not found")))?;
        Ok(DescribeTableReply {
            schema: schema.clone(),
            directory: dir.clone(),
        })
    }
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        let guard = self.tables.lock();
        let mut all: Vec<TableSchema> = guard.values().map(|(s, _)| s.clone()).collect();
        all.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if let Some(start) = req.exclusive_start_table_name.as_deref() {
            all.retain(|s| s.name.as_str() > start);
        }
        let has_more = all.len() > req.limit;
        let tables: Vec<TableSchema> = all.into_iter().take(req.limit).collect();
        let last = has_more.then(|| tables.last().unwrap().name.clone());
        Ok(ListTablesReply {
            tables,
            last_evaluated_table_name: last,
        })
    }
    fn delete_table(&self, _table_name: &str) -> Result<DeleteTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
}

impl PartitionExecutor for MockStreamCluster {
    fn resolve_schema(&self, table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
        self.describe_table(table_name).map(|r| Arc::new(r.schema))
    }
    fn resolve_schema_by_id(&self, table_id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        let guard = self.tables.lock();
        guard
            .values()
            .find(|(s, _)| s.id == table_id)
            .map(|(s, _)| Arc::new(s.clone()))
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        let guard = self.tables.lock();
        guard
            .values()
            .find(|(s, _)| s.id == table_id)
            .map(|(_, d)| Arc::new(d.clone()))
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }
    fn route_key(&self, table_id: TableId, _pk: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(self.directory(table_id)?.partitions[0].clone())
    }
    fn port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::validation("not mounted"))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::validation("not mounted"))
    }
    fn stream_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        Ok(Arc::new(MockStreamPort {
            logs: Arc::clone(&self.logs),
        }))
    }
}

impl VectorGatewayBackend for MockStreamCluster {
    fn vector_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
    fn compact_vectors_cluster(
        &self,
        _req: &contracts::table::CompactVectorsReq,
    ) -> Result<contracts::table::CompactVectorsResp, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
}

pub(super) fn item_with(pk: &str, val: &str) -> Item {
    let mut item = Item::new();
    item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert("v".to_owned(), AttributeValue::S(val.to_owned()));
    item
}

pub(super) fn stream_schema(
    id: u64,
    name: &str,
    view_type: StreamViewType,
    label_ms: u64,
) -> TableSchema {
    let mut s = make_schema(id, name, false, 0, 0);
    s.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(view_type),
        label_ms,
    });
    s
}

pub(super) fn make_record(
    table_id: u64,
    partition_id: u64,
    seq: u64,
    kind: CdcEventKind,
    pk: &str,
    old_val: Option<&str>,
    new_val: Option<&str>,
) -> TableStreamRecord {
    TableStreamRecord {
        table_id: TableId(table_id),
        partition_id: PartitionId(partition_id),
        sequence: seq,
        timestamp_ms: 1_712_750_400_000 + seq * 1000,
        kind,
        key: TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: None,
        },
        old_image: old_val.map(|v| item_with(pk, v)),
        new_image: new_val.map(|v| item_with(pk, v)),
    }
}

#[test]
fn sdk_conformance_insert_modify_remove_per_shard_across_all_four_view_types() {
    let key = [0x42u8; 32];
    let sctx = StreamDispatchContext {
        caller_namespace: "root",
        token_key: &key,
        now_ms: 1_712_750_500_000,
    };

    for (idx, view_type) in [
        StreamViewType::KeysOnly,
        StreamViewType::NewImage,
        StreamViewType::OldImage,
        StreamViewType::NewAndOldImages,
    ]
    .into_iter()
    .enumerate()
    {
        let cluster = MockStreamCluster::new();
        let tid = 10 + idx as u64;
        let schema = stream_schema(tid, "orders", view_type, 1_712_750_400_000);
        let label = schema.stream_specification.as_ref().unwrap().label();
        cluster.insert_table(schema, vec![1, 2]);

        // Partition 1: INSERT -> MODIFY -> REMOVE
        cluster.push_record(make_record(
            tid,
            1,
            1,
            CdcEventKind::Insert,
            "k1",
            None,
            Some("a"),
        ));
        cluster.push_record(make_record(
            tid,
            1,
            2,
            CdcEventKind::Modify,
            "k1",
            Some("a"),
            Some("b"),
        ));
        cluster.push_record(make_record(
            tid,
            1,
            3,
            CdcEventKind::Remove,
            "k1",
            Some("b"),
            None,
        ));
        // Partition 2: independent per-shard order
        cluster.push_record(make_record(
            tid,
            2,
            1,
            CdcEventKind::Insert,
            "p2",
            None,
            Some("z"),
        ));

        let listed =
            handle_list_streams(&json!({}), cluster.as_ref(), cluster.as_ref(), &sctx).unwrap();
        let stream_arn = listed["Streams"][0]["StreamArn"].as_str().unwrap();
        assert_eq!(
            stream_arn,
            format!("arn:aws:dynamodb:us-east-1:000000000000:table/orders/stream/{label}")
        );

        let described = handle_describe_stream(
            &json!({ "StreamArn": stream_arn }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        assert_eq!(described["StreamDescription"]["StreamStatus"], "ENABLED");
        let shards = described["StreamDescription"]["Shards"].as_array().unwrap();
        assert_eq!(shards.len(), 2);
        assert_eq!(
            shards[0]["ShardId"],
            format!("shardId-00000000000000000001-{label}")
        );
        assert_eq!(
            shards[1]["ShardId"],
            format!("shardId-00000000000000000002-{label}")
        );
        assert!(
            shards[0]["SequenceNumberRange"]
                .get("EndingSequenceNumber")
                .is_none()
        );

        let iter_resp = handle_get_shard_iterator(
            &json!({
                "StreamArn": stream_arn,
                "ShardId": shards[0]["ShardId"],
                "ShardIteratorType": "TRIM_HORIZON",
            }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        let iter_token = iter_resp["ShardIterator"].as_str().unwrap();

        let rec_resp = handle_get_records(
            &json!({ "ShardIterator": iter_token }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        assert!(
            rec_resp["NextShardIterator"].is_string(),
            "NextShardIterator must always be present while stream is enabled"
        );
        let recs = rec_resp["Records"].as_array().unwrap();
        assert_eq!(recs.len(), 3);
        let names: Vec<&str> = recs
            .iter()
            .map(|r| r["eventName"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["INSERT", "MODIFY", "REMOVE"]);

        for (i, rec) in recs.iter().enumerate() {
            assert_eq!(rec["eventVersion"], "1.1");
            assert_eq!(rec["eventSource"], "aws:dynamodb");
            assert_eq!(rec["awsRegion"], "us-east-1");
            let ddb = &rec["dynamodb"];
            assert_eq!(ddb["Keys"]["pk"]["S"], "k1");
            assert_eq!(ddb["SequenceNumber"], format!("{:021}", i + 1));
            assert!(ddb["SizeBytes"].as_u64().unwrap() > 0);
            assert!(ddb["ApproximateCreationDateTime"].as_f64().is_some());

            let has_new = ddb.get("NewImage").is_some();
            let has_old = ddb.get("OldImage").is_some();
            match (view_type, i) {
                (StreamViewType::KeysOnly, _) => assert!(!has_new && !has_old),
                (StreamViewType::NewImage, 0 | 1) => assert!(has_new && !has_old),
                (StreamViewType::NewImage, 2) => assert!(!has_new && !has_old),
                (StreamViewType::OldImage, 0) => assert!(!has_new && !has_old),
                (StreamViewType::OldImage, 1 | 2) => assert!(!has_new && has_old),
                (StreamViewType::NewAndOldImages, 0) => assert!(has_new && !has_old),
                (StreamViewType::NewAndOldImages, 1) => assert!(has_new && has_old),
                (StreamViewType::NewAndOldImages, 2) => assert!(!has_new && has_old),
                _ => unreachable!(),
            }
        }

        // Empty tail poll still returns NextShardIterator while enabled.
        let tail = handle_get_records(
            &json!({ "ShardIterator": rec_resp["NextShardIterator"] }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        assert!(tail["Records"].as_array().unwrap().is_empty());
        assert!(tail["NextShardIterator"].is_string());

        // Partition 1 has only its own record.
        let p1_iter = handle_get_shard_iterator(
            &json!({
                "StreamArn": stream_arn,
                "ShardId": shards[1]["ShardId"],
                "ShardIteratorType": "TRIM_HORIZON",
            }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        let p1_recs = handle_get_records(
            &json!({ "ShardIterator": p1_iter["ShardIterator"] }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx,
        )
        .unwrap();
        assert_eq!(p1_recs["Records"].as_array().unwrap().len(), 1);
        assert_eq!(p1_recs["Records"][0]["dynamodb"]["Keys"]["pk"]["S"], "p2");
    }
}

#[test]
fn retention_trim_horizon_stale_seq_disabled_and_iterator_types() {
    let key = [0x11u8; 32];
    let sctx = StreamDispatchContext {
        caller_namespace: "root",
        token_key: &key,
        now_ms: 1_712_750_500_000,
    };
    let cluster = MockStreamCluster::new();
    let schema = stream_schema(
        20,
        "events",
        StreamViewType::NewAndOldImages,
        1_712_750_400_000,
    );
    let label = schema.stream_specification.as_ref().unwrap().label();
    cluster.insert_table(schema, vec![1]);

    for seq in 1..=5 {
        cluster.push_record(make_record(
            20,
            1,
            seq,
            CdcEventKind::Insert,
            &format!("k{seq}"),
            None,
            Some("v"),
        ));
    }
    // Retention reclaims seq 1..=3; only 4 and 5 remain.
    cluster.trim_before(TableId(20), PartitionId(1), 4);

    let stream_arn = format!("arn:aws:dynamodb:us-east-1:000000000000:table/events/stream/{label}");
    let shard_id = format!("shardId-00000000000000000001-{label}");

    let desc = handle_describe_stream(
        &json!({ "StreamArn": stream_arn }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    assert_eq!(
        desc["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["StartingSequenceNumber"],
        "000000000000000000004"
    );

    // TRIM_HORIZON returns only retained records (4, 5).
    let trim_iter = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "TRIM_HORIZON",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    let trim_recs = handle_get_records(
        &json!({ "ShardIterator": trim_iter["ShardIterator"] }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    let seqs: Vec<&str> = trim_recs["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["dynamodb"]["SequenceNumber"].as_str().unwrap())
        .collect();
    assert_eq!(seqs, vec!["000000000000000000004", "000000000000000000005"]);

    // Stale seq -> TrimmedDataAccessException (AT_SEQUENCE_NUMBER & AFTER_SEQUENCE_NUMBER).
    let stale_at = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "AT_SEQUENCE_NUMBER",
            "SequenceNumber": "000000000000000000002",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap_err();
    assert_eq!(stale_at.code, DynamoErrorCode::TrimmedDataAccessException);

    let stale_after = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "AFTER_SEQUENCE_NUMBER",
            "SequenceNumber": "000000000000000000002",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap_err();
    assert_eq!(
        stale_after.code,
        DynamoErrorCode::TrimmedDataAccessException
    );

    // Valid AT_SEQUENCE_NUMBER(4), then trim 4 before GetRecords -> TrimmedDataAccessException.
    let at_four = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "AT_SEQUENCE_NUMBER",
            "SequenceNumber": "4",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    cluster.trim_before(TableId(20), PartitionId(1), 5);
    let err = handle_get_records(
        &json!({ "ShardIterator": at_four["ShardIterator"] }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::TrimmedDataAccessException);

    // LATEST sees only newly written seq 6.
    let latest_iter = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "LATEST",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    cluster.push_record(make_record(
        20,
        1,
        6,
        CdcEventKind::Insert,
        "k6",
        None,
        Some("new"),
    ));
    let latest_recs = handle_get_records(
        &json!({ "ShardIterator": latest_iter["ShardIterator"] }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    assert_eq!(latest_recs["Records"].as_array().unwrap().len(), 1);
    assert_eq!(
        latest_recs["Records"][0]["dynamodb"]["Keys"]["pk"]["S"],
        "k6"
    );

    // Disabled stream shows DISABLED + EndingSequenceNumber and omits NextShardIterator once drained.
    cluster.disable_stream("events");
    let desc_off = handle_describe_stream(
        &json!({ "StreamArn": stream_arn }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    assert_eq!(desc_off["StreamDescription"]["StreamStatus"], "DISABLED");
    assert_eq!(
        desc_off["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["EndingSequenceNumber"],
        "000000000000000000006"
    );
    let drained = handle_get_records(
        &json!({ "ShardIterator": latest_recs["NextShardIterator"] }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx,
    )
    .unwrap();
    assert!(drained.get("NextShardIterator").is_none());
}

#[test]
fn iterator_expiry_15m_tamper_limit_bounds_and_one_mb_cap() {
    let key = [0x99u8; 32];
    let cluster = MockStreamCluster::new();
    let schema = stream_schema(30, "big", StreamViewType::NewImage, 1_712_750_400_000);
    let label = schema.stream_specification.as_ref().unwrap().label();
    cluster.insert_table(schema, vec![1]);

    // 4 records of ~350 KiB each -> > 1 MB total.
    let big_val = "x".repeat(350 * 1024);
    for seq in 1..=4 {
        cluster.push_record(make_record(
            30,
            1,
            seq,
            CdcEventKind::Insert,
            &format!("k{seq}"),
            None,
            Some(&big_val),
        ));
    }

    let stream_arn = format!("arn:aws:dynamodb:us-east-1:000000000000:table/big/stream/{label}");
    let shard_id = format!("shardId-00000000000000000001-{label}");
    let t0 = 1_712_750_500_000u64;
    let sctx_t0 = StreamDispatchContext {
        caller_namespace: "root",
        token_key: &key,
        now_ms: t0,
    };

    let iter_str = handle_get_shard_iterator(
        &json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "TRIM_HORIZON",
        }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx_t0,
    )
    .unwrap()["ShardIterator"]
        .as_str()
        .unwrap()
        .to_owned();

    // Limit bounds: 0 and 1001 rejected.
    assert_eq!(
        handle_get_records(
            &json!({ "ShardIterator": iter_str, "Limit": 0 }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx_t0
        )
        .unwrap_err()
        .code,
        DynamoErrorCode::ValidationException
    );
    assert_eq!(
        handle_get_records(
            &json!({ "ShardIterator": iter_str, "Limit": 1001 }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx_t0
        )
        .unwrap_err()
        .code,
        DynamoErrorCode::LimitExceededException
    );

    // Tampered token rejected.
    let mut tampered = iter_str.clone().into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(tampered).unwrap();
    assert_eq!(
        handle_get_records(
            &json!({ "ShardIterator": tampered }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx_t0
        )
        .unwrap_err()
        .code,
        DynamoErrorCode::ValidationException
    );

    // 1 MB cap splits 4 x 350 KiB records across two GetRecords calls with zero loss.
    let page1 = handle_get_records(
        &json!({ "ShardIterator": iter_str, "Limit": 1000 }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx_t0,
    )
    .unwrap();
    let p1_recs = page1["Records"].as_array().unwrap();
    assert_eq!(
        p1_recs.len(),
        2,
        "2 x 350 KiB fits under 1 MB, 3rd exceeds 1 MB"
    );
    assert!(serde_json::to_vec(&page1).unwrap().len() <= MAX_GET_RECORDS_BYTES);

    let page2 = handle_get_records(
        &json!({ "ShardIterator": page1["NextShardIterator"], "Limit": 1000 }),
        cluster.as_ref(),
        cluster.as_ref(),
        &sctx_t0,
    )
    .unwrap();
    let p2_recs = page2["Records"].as_array().unwrap();
    assert_eq!(p2_recs.len(), 2);
    assert_eq!(
        p2_recs[0]["dynamodb"]["SequenceNumber"],
        "000000000000000000003"
    );
    assert_eq!(
        p2_recs[1]["dynamodb"]["SequenceNumber"],
        "000000000000000000004"
    );

    // Injected clock: exactly 15 minutes is valid; 15 minutes + 1 ms -> ExpiredIteratorException.
    let sctx_15m = StreamDispatchContext {
        caller_namespace: "root",
        token_key: &key,
        now_ms: t0 + ITERATOR_TTL_MS,
    };
    assert!(
        handle_get_records(
            &json!({ "ShardIterator": iter_str, "Limit": 1 }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx_15m
        )
        .is_ok()
    );
    let sctx_expired = StreamDispatchContext {
        caller_namespace: "root",
        token_key: &key,
        now_ms: t0 + ITERATOR_TTL_MS + 1,
    };
    assert_eq!(
        handle_get_records(
            &json!({ "ShardIterator": iter_str }),
            cluster.as_ref(),
            cluster.as_ref(),
            &sctx_expired
        )
        .unwrap_err()
        .code,
        DynamoErrorCode::ExpiredIteratorException
    );
}

#[tokio::test]
async fn http_gateway_iam_get_records_denied_namespace_isolation_and_expiry() {
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let mut cfg = AuthConfig::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    let authority = Arc::new(Authority::new(platform, cfg).await.unwrap());
    let actor = ActorAuthority::root();

    for ns in ["root", "tenant-b"] {
        authority
            .authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: ns.into(),
                    display_name: Some(ns.into()),
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }

    // Role 1 (root): ListStreams + DescribeStream + GetShardIterator ONLY (no GetRecords).
    authority
        .authz_store()
        .upsert_policy(
            &actor,
            UpsertPolicyInput {
                namespace: "root".into(),
                name: "no-get-records".into(),
                description: None,
                policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:ListStreams","dynamodb:DescribeStream","dynamodb:GetShardIterator"],"Resource":"*"}]}"#.into(),
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "stream-meta-only".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec!["root/no-get-records".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    // Role 2 (tenant-b): full dynamodb:* on *, different namespace.
    authority
        .authz_store()
        .upsert_policy(
            &actor,
            UpsertPolicyInput {
                namespace: "tenant-b".into(),
                name: "all-ddb".into(),
                description: None,
                policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#.into(),
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "tenant-b".into(),
                name: "tenant-b-reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec!["tenant-b/all-ddb".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    // Role 3 (root): full dynamodb:* on *.
    authority
        .authz_store()
        .upsert_policy(
            &actor,
            UpsertPolicyInput {
                namespace: "root".into(),
                name: "root-full".into(),
                description: None,
                policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#.into(),
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "root-reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec!["root/root-full".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    let issue_role = |role_arn: &'static str, sub: &'static str| {
        let auth_clone = Arc::clone(&authority);
        async move {
            let now = model::time::now_secs();
            auth_clone
                .issue_verified_web_identity(VerifiedWebIdentityInput {
                    identity: Identity {
                        provider: IdentityProvider::Oidc,
                        issuer: "https://idp.gamja.test".into(),
                        tenant: None,
                        local_idp_kind: None,
                        subject: sub.into(),
                        display_name: Some(sub.into()),
                        email: None,
                        groups: Vec::new(),
                        roles: Vec::new(),
                        claims: BTreeMap::new(),
                        aud: vec!["gamja-sts".into()],
                        tags: BTreeMap::new(),
                        transitive_tag_keys: Vec::new(),
                        source_identity: None,
                    },
                    token_exp: now + 3600,
                    email_verified: Some(true),
                    role_arn,
                    session_name: "stream-test-session",
                    duration_seconds: Some(900),
                    session_policy_json: None,
                    tags: &[],
                    transitive_tag_keys: &[],
                    source_identity: None,
                })
                .await
                .unwrap()
                .credentials
        }
    };

    let meta_only_creds = issue_role("arn:gamja:iam::root:role/stream-meta-only", "sub-meta").await;
    let tenant_b_creds = issue_role("arn:gamja:iam::tenant-b:role/tenant-b-reader", "sub-b").await;
    let root_full_creds = issue_role("arn:gamja:iam::root:role/root-reader", "sub-root").await;

    let cluster = MockStreamCluster::new();
    let schema = stream_schema(
        40,
        "orders",
        StreamViewType::NewAndOldImages,
        1_712_750_400_000,
    );
    let label = schema.stream_specification.as_ref().unwrap().label();
    cluster.insert_table(schema, vec![1]);
    cluster.push_record(make_record(
        40,
        1,
        1,
        CdcEventKind::Insert,
        "o1",
        None,
        Some("ok"),
    ));

    let clock = Arc::new(ManualClock::new(1_712_750_500_000));
    let token_key: Zeroizing<[u8; 32]> = authority.derive_domain_key(STREAM_ITERATOR_DOMAIN);
    let verifier =
        Arc::new(SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(&authority))).unwrap());
    let admission = Arc::new(TableAdmissionController::new(16 * 1024 * 1024, 0, 0, 5).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(16)).unwrap();
    let app = GatewayApp::new_with_stream_runtime(
        Arc::clone(&cluster) as _,
        Arc::clone(&cluster) as _,
        Arc::clone(&cluster) as _,
        admission,
        plane,
        verifier,
        GatewayRuntimeConfig {
            limits: GatewayLimits::new(16 * 1024 * 1024, Duration::from_secs(5)),
            stream_token_key: Some(token_key),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    );

    let send_stream = |op: &str, creds: &auth::sts::TemporaryCredentials, body: Value| {
        let app = Arc::clone(&app);
        let target = format!("DynamoDBStreams_20120810.{op}");
        let raw = serde_json::to_vec(&body).unwrap();
        let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &creds.access_key_id,
                secret_key: creds.secret_access_key.expose_secret(),
                region: "us-east-1",
                service: "dynamodb",
            },
            "POST",
            "/",
            "localhost",
            &amz_date,
            Some(&target),
            &raw,
        );
        let session_token = creds.session_token.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/")
                .header("host", "localhost")
                .header("x-amz-date", &amz_date)
                .header("x-amz-content-sha256", crate::auth_sigv4::sha256_hex(&raw))
                .header("x-amz-target", &target)
                .header("x-amz-security-token", session_token)
                .header("authorization", auth_hdr)
                .body(Full::new(Bytes::from(raw)))
                .unwrap();
            let resp = app.handle_http_body(req).await;
            let status = resp.status();
            let bytes = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .unwrap()
                .to_bytes();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    // 1. Other-namespace principal (tenant-b) sees 0 root streams in ListStreams.
    let (st, tb_list) = send_stream("ListStreams", &tenant_b_creds, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(tb_list["Streams"].as_array().unwrap().is_empty());

    // 2. Root principal without GetRecords can ListStreams, DescribeStream, GetShardIterator...
    let (st, list_body) = send_stream("ListStreams", &meta_only_creds, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let stream_arn = list_body["Streams"][0]["StreamArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let shard_id = format!("shardId-00000000000000000001-{label}");

    let (st, _) = send_stream(
        "DescribeStream",
        &meta_only_creds,
        json!({ "StreamArn": stream_arn }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, iter_body) = send_stream(
        "GetShardIterator",
        &meta_only_creds,
        json!({
            "StreamArn": stream_arn,
            "ShardId": shard_id,
            "ShardIteratorType": "TRIM_HORIZON",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let shard_iter = iter_body["ShardIterator"].as_str().unwrap().to_owned();

    // ...but is DENIED on GetRecords!
    let (st, denied) = send_stream(
        "GetRecords",
        &meta_only_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        denied["__type"]
            .as_str()
            .unwrap()
            .ends_with("#AccessDeniedException")
    );

    // 3. Cross-namespace DescribeStream / GetRecords denied for tenant-b.
    let (st, cross_desc) = send_stream(
        "DescribeStream",
        &tenant_b_creds,
        json!({ "StreamArn": stream_arn }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        cross_desc["__type"]
            .as_str()
            .unwrap()
            .ends_with("#AccessDeniedException")
    );

    let (st, cross_rec) = send_stream(
        "GetRecords",
        &tenant_b_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        cross_rec["__type"]
            .as_str()
            .unwrap()
            .ends_with("#AccessDeniedException")
    );

    // 4. Root full reader succeeds on GetRecords, then fails with ExpiredIteratorException after 15m+1ms.
    let (st, ok_recs) = send_stream(
        "GetRecords",
        &root_full_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_recs["Records"].as_array().unwrap().len(), 1);

    clock.advance_ms(ITERATOR_TTL_MS + 1);
    let (st, exp_body) = send_stream(
        "GetRecords",
        &root_full_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        exp_body["__type"]
            .as_str()
            .unwrap()
            .ends_with("#ExpiredIteratorException")
    );
}
