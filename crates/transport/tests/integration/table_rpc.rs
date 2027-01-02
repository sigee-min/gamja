use super::common::{TestCerts, mtls_addr};
use contracts::{
    admission::Credits,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    table::*,
};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ControllerClient, ControllerHandler,
    ControllerHttpResponse, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, ListTablesReply,
    ListTablesRequest, MultiplexServices, ServerConfig, SplitPartitionReply, SplitPartitionRequest,
    TableDirectoryRequest, TableServices, TableSplitPort, start_controller_tls,
};

fn schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        ownership: contracts::table::TableOwnership::user("root"),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![VectorIndexSpec {
            embedding: None,
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Int8Scalar,
            nlist: 4,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "tag_idx".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        }],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            embedding: None,
            name: "mv_idx".into(),
            attribute: "tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: VectorCompression::RaBitQ4,
        }],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}
fn item(pk: &str, sk: &str, val: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::S(sk.into())),
        ("val".into(), AttributeValue::S(val.into())),
    ])
}
fn tkey(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}
fn get_req(tid: TableId, pk: &str, sk: &str, cr: bool) -> GetItemReq {
    GetItemReq {
        table_id: tid,
        key: tkey(pk, sk),
        consistent_read: cr,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}
fn put_req(tid: TableId, pk: &str, sk: &str, val: &str, rv: ReturnValues) -> PutItemReq {
    PutItemReq {
        table_id: tid,
        item: item(pk, sk, val),
        condition: None,
        return_values: rv,
    }
}
fn scan_req(tid: TableId, limit: usize, cr: bool, filter: Option<FilterExpr>) -> ScanReq {
    ScanReq {
        table_id: tid,
        index_name: None,
        filter,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: cr,
        segment: 0,
        total_segments: 1,
        limit,
        exclusive_start_key: None,
    }
}
fn query_req(
    tid: TableId,
    kc: (&str, &str, &str),
    limit: usize,
    cr: bool,
    filter: Option<FilterExpr>,
) -> QueryReq {
    QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: kc.0.into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(kc.1.into(), AttributeValue::S(kc.2.into()))]),
        },
        filter,
        selection: Default::default(),
        expr_attr_names: BTreeMap::new(),
        consistent_read: cr,
        scan_index_forward: true,
        limit,
        exclusive_start_key: None,
    }
}

/// Thin transport-boundary wrapper over `contracts_test_support::MemTable`, preserving real
/// item storage, update/condition evaluation and 2PC while exposing transport fault/spy controls
/// and wire-level vector/CDC/split stubs.
struct TableRpcBoundary {
    inner: contracts_test_support::MemTable,
    schema: TableSchema,
    dir: PartitionDirectorySnapshot,
    moved: Mutex<Option<Vec<u8>>>,
    deadlines: Mutex<Vec<u64>>,
    calls: AtomicUsize,
    ctl: Mutex<(Vec<&'static str>, Vec<String>, u8)>,
}

impl TableRpcBoundary {
    fn with_schema(schema: TableSchema, gid: ReplicaGroupId, pid: PartitionId) -> Self {
        let tid = schema.id;
        let inner = contracts_test_support::MemTable::new();
        inner.create_table(&schema).unwrap();
        let dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: pid,
                table_id: tid,
                start_key: vec![],
                end_key: None,
                group_id: gid,
                epoch: 1,
            }],
        };
        Self {
            inner,
            schema,
            dir,
            moved: Mutex::default(),
            deadlines: Mutex::default(),
            calls: AtomicUsize::new(0),
            ctl: Mutex::default(),
        }
    }

    fn pk(i: &Item) -> &str {
        match i.get("pk") {
            Some(AttributeValue::S(s)) => s,
            _ => "",
        }
    }
    fn page(
        &self,
        k: Option<&TableKey>,
        n: usize,
        f: bool,
        flt: Option<&FilterExpr>,
        proj: Option<&str>,
    ) -> Result<(Vec<Item>, Option<TableKey>, usize)> {
        let mut c = self.ctl.lock().unwrap();
        c.1.push(format!("R:{}", flt.is_some()));
        if c.2 & 4 != 0 {
            return Err(Error::InvalidArgument("peer-err".into()));
        }
        let mut r = self
            .inner
            .snapshot_rows()
            .remove(&self.schema.id)
            .unwrap_or_default();
        if !f {
            r.reverse();
        }
        if let Some(KeyScalar::String(s)) = k.map(|k| &k.pk) {
            r.retain(|i| Self::pk(i) != s && (Self::pk(i) > s.as_str()) == f);
        }
        let sc = r.len().min(n);
        r.truncate(n);
        let last = r
            .last()
            .filter(|_| sc >= n && c.2 & 2 == 0)
            .map(|i| TableKey::from_item(i, &self.schema.key_schema))
            .transpose()?;
        if let Some(flt) = flt {
            r.retain(|i| {
                !flt.expr_attr_values
                    .values()
                    .any(|v| i.get("pk") == Some(v))
            });
        }
        if proj.is_some() || c.2 & 1 != 0 {
            for i in &mut r {
                i.remove("pk");
                i.remove("sk");
            }
        }
        Ok((r, last, sc))
    }
    fn new(tid: TableId, gid: ReplicaGroupId, pid: PartitionId) -> Self {
        let mut s = schema(tid, "orders");
        s.incarnation = 42;
        s.schema_version = 2;
        s.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1000,
        });
        Self::with_schema(s, gid, pid)
    }

    fn check(&self, pk: &KeyScalar) -> Result<()> {
        if let Some(th) = self.moved.lock().unwrap().as_ref()
            && pk.encode_order_key()?.as_slice() >= th.as_slice()
        {
            return Err(contracts::table::partition_out_of_split_range(
                self.schema.id,
                2,
            ));
        }
        Ok(())
    }
}

impl contracts_test_support::TestTablePort for TableRpcBoundary {
    fn delegate(&self) -> Option<&dyn TablePort> {
        Some(&self.inner)
    }
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let k = TableKey::from_item(&r.item, &self.schema.key_schema)?;
        self.check(&k.pk)?;
        self.inner.put_item(r)
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.check(&r.key.pk)?;
        self.inner.get_item(r)
    }
    fn batch_get(&self, r: &BatchGetReq) -> Result<BatchGetResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        // Key `!n` is an uncertain outcome with `n` detail bytes; a `+` key overruns the grant.
        match r.tables.first().map(|t| &t.keys[0].pk) {
            Some(KeyScalar::String(s)) if s.starts_with('!') => Err(Error::OutcomeUnknown(
                "u".repeat(s[1..].parse().unwrap()).into(),
            )),
            Some(KeyScalar::String(s)) if s.starts_with('+') => {
                let (tables, page_bytes) = (r.tables.clone(), None);
                self.inner.batch_get(&BatchGetReq { tables, page_bytes })
            }
            _ => self.inner.batch_get(r),
        }
    }
    fn batch_write(&self, r: &BatchWriteReq) -> Result<BatchWriteResp> {
        let mut c = self.ctl.lock().unwrap();
        for op in r.tables.iter().flat_map(|t| &t.ops) {
            c.1.push(match op {
                BatchWriteOp::Put(i) => format!("P:{}", Self::pk(i)),
                BatchWriteOp::Delete(k) => format!("D:{:?}", k.pk),
            });
        }
        if c.0.is_empty() {
            return self.inner.batch_write(r);
        }
        let tid = self.schema.id;
        let unprocessed = match c.0.remove(0) {
            "mv" => return Err(partition_out_of_split_range(tid, 2)),
            "unk" => return Err(Error::OutcomeUnknown("t".into())),
            "bad" => return Err(Error::InvalidArgument("b".into())),
            "" => vec![],
            s => vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(item(s, "sk-1", s))],
            }],
        };
        Ok(BatchWriteResp { unprocessed })
    }
    fn query(&self, r: &QueryReq) -> Result<QueryResp> {
        let (items, last_evaluated_key, scanned_count) = self.page(
            r.exclusive_start_key.as_ref(),
            r.limit,
            r.scan_index_forward,
            r.filter.as_ref(),
            r.selection.expression(),
        )?;
        Ok(QueryResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }
}

impl TablePort for TableRpcBoundary {
    contracts_test_support::impl_table_port!();
    fn transact_write_before(&self, r: &TransactWriteReq, before_ms: u64) -> Result<()> {
        self.deadlines.lock().unwrap().push(before_ms);
        self.inner.transact_write_before(r, before_ms)
    }
}

impl VectorSearchPort for TableRpcBoundary {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "hit")),
                score: 0.99,
            }],
            probed_lists: r.nprobe.unwrap_or(2),
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "h")),
                score: 0.88,
                dense_rank: Some(1),
                sparse_rank: Some(2),
            }],
            plan: r.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 32,
                selectivity_bps: 450,
            }),
        })
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "mv")),
                score: 1.75,
            }],
            plan: r.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 16,
                selectivity_bps: 10_000,
            }),
        })
    }
}
impl TableScanPort for TableRpcBoundary {
    fn scan(&self, r: &ScanReq) -> Result<ScanResp> {
        if r.limit == 10 && r.filter.is_none() {
            return self.inner.scan(r);
        }
        let (items, last_evaluated_key, scanned_count) = self.page(
            r.exclusive_start_key.as_ref(),
            r.limit,
            true,
            r.filter.as_ref(),
            r.projection_expr.as_deref(),
        )?;
        Ok(ScanResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }
}
impl StreamConsumerPort for TableRpcBoundary {
    fn poll_cdc(&self, r: &PollCdcReq) -> Result<PollCdcResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: r.table_id,
                partition_id: r.partition_id,
                sequence: r.after_sequence + 1,
                timestamp_ms: 1000,
                kind: CdcEventKind::Insert,
                key: tkey("pk-1", "sk-1"),
                old_image: None,
                new_image: Some(item("pk-1", "sk-1", "v1")),
            }],
            high_watermark: r.after_sequence + 1,
            stream_generations: vec![StreamGeneration {
                label_ms: 1000,
                view_type: StreamViewType::NewImage,
                enabled: r.after_sequence == 0,
                activation_seq: 1,
                closure_seq: (r.after_sequence > 0).then_some(2),
            }],
        })
    }
}
impl PartitionDirectoryPort for TableRpcBoundary {
    fn is_platform_managed_table(&self, tid: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(tid)
    }
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(tid)
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(n)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        (self.dir.table_id == tid)
            .then(|| self.dir.clone())
            .ok_or(Error::NotFound)
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}
impl TableDdlPort for TableRpcBoundary {
    fn create_table(&self, _: &TableSpec) -> Result<TableSchema> {
        Ok(self.schema.clone())
    }
    fn update_table_schema(
        &self,
        _: TableId,
        _: u64,
        _: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        Ok(self.schema.clone())
    }
    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.inner.list_tables())
    }
    fn delete_table(&self, _: TableId) -> Result<()> {
        unreachable!()
    }
}

impl TableSplitPort for TableRpcBoundary {
    fn find_median_split_key(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        Ok(Some(KeyScalar::String("pk-m".into()).encode_order_key()?))
    }
    fn export_range_snapshot(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>> {
        Ok(b"GJSPL1-snap".to_vec())
    }
    fn export_range_snapshot_page(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        after: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        if after.is_none() {
            Ok((b"GJSPL1-snap".to_vec(), Some(b"cursor-1".to_vec())))
        } else {
            Ok((b"GJSPL1-snap".to_vec(), None))
        }
    }
    fn import_range_snapshot(&self, b: &[u8], _: u64) -> Result<usize> {
        assert_eq!(b, b"GJSPL1-snap");
        Ok(7)
    }
    fn seal_split_range(&self, _: &SplitSealReq) -> Result<u64> {
        Ok(2)
    }
    fn purge_fenced_out_split_range(&self, _: &SplitPurgeReq) -> Result<SplitPurgePage> {
        Ok(SplitPurgePage {
            purged: 3,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, s: &TableSchema) -> Result<()> {
        assert_eq!(s.id, self.schema.id);
        Ok(())
    }
    fn drop_table_schema(&self, tid: TableId) -> Result<()> {
        assert_eq!(tid, self.schema.id);
        Ok(())
    }
}

#[test]
fn table_binary_rpc_rbac_memory_reserve_and_metrics() -> Result<()> {
    // Reject legacy ownerless records (binary wire and JSON) and invalid namespaces on decode/validate.
    let mut acme_schema = schema(TableId(99), "owned_orders");
    acme_schema.ownership = TableOwnership::user("acme");
    let encoded = encode_table_schema(&acme_schema)?;
    assert_eq!(
        decode_table_schema(&encoded)?.ownership,
        TableOwnership::user("acme")
    );
    let ns_needle = [0u8, 0, 0, 0, 4, b'a', b'c', b'm', b'e'];
    let ns_pos = encoded
        .windows(ns_needle.len())
        .position(|w| w == ns_needle)
        .unwrap();
    let mut legacy_wire = encoded[..=ns_pos].to_vec();
    legacy_wire.extend_from_slice(&encoded[ns_pos + ns_needle.len()..]);
    assert!(decode_table_schema(&legacy_wire).is_err());
    let mut legacy_json = serde_json::to_value(&acme_schema).unwrap();
    legacy_json["ownership"] = serde_json::json!("User");
    let mut missing_json = legacy_json.clone();
    missing_json.as_object_mut().unwrap().remove("ownership");
    for bad in [legacy_json, missing_json] {
        assert!(serde_json::from_value::<TableSchema>(bad).is_err());
    }
    acme_schema.ownership = TableOwnership::user("BAD_NS");
    assert!(encode_table_schema(&acme_schema).is_err());

    let certs = TestCerts::new("table-rpc-test")?;
    let (srv_c, gw_c, ctrl_c, con_c, csi_c) = (
        certs.issue(PeerRole::Agent, "a1")?,
        certs.issue(PeerRole::GatewayTable, "gw1")?,
        certs.issue(PeerRole::Controller, "c1")?,
        certs.issue(PeerRole::Console, "con1")?,
        certs.issue(PeerRole::CsiNode, "csi1")?,
    );
    let s3_c = certs.issue(PeerRole::GatewayS3, "s3gw1")?;
    let (be, hits, deny) = (
        Arc::new(TableRpcBoundary::new(
            TableId(1),
            ReplicaGroupId([1; 16]),
            PartitionId(1),
        )),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let credits = Credits::new(4, 16 << 20, 8 << 20, [false, true, false])?;
    let mut cfg = ServerConfig::mtls(mtls_addr());
    cfg.node_credits = Some(credits.clone());
    let (hc, dc) = (hits.clone(), deny.clone());
    cfg.memory_reserve = Some(Arc::new(move |b| {
        hc.fetch_add(1, Ordering::Relaxed);
        if dc.load(Ordering::Acquire) {
            Err(Error::ResourceExhausted("full".into()))
        } else {
            Ok(Box::new(b))
        }
    }));
    let srv = srv_c.serve(
        cfg,
        MultiplexServices::default().with_table(
            TableServices::from_ports(be.clone(), be.clone(), be.clone())
                .with_ddl(be.clone())
                .with_scan(be.clone())
                .with_directory(be.clone())
                .with_split(be.clone()),
        ),
    )?;
    let a = srv.address();
    let (gw, ctrl, console, csi, s3gw, tid) = (
        gw_c.table(a)?,
        ctrl_c.table(a)?,
        con_c.table(a)?,
        csi_c.table(a)?,
        s3_c.table(a)?,
        TableId(1),
    );

    assert!(
        gw.put_item(&put_req(tid, "pk-1", "sk-1", "hello", ReturnValues::AllNew))?
            .attributes
            .is_some()
    );
    assert_eq!(be.calls.load(Ordering::Relaxed), 1);
    assert_eq!(srv.rpc_metrics().table_snapshot().write_ops_total, 1);
    assert_eq!(gw.list_tables()?, vec![be.schema.clone()]);
    assert_eq!(be.calls.load(Ordering::Relaxed), 2);
    assert_eq!(srv.rpc_metrics().table_snapshot().read_ops_total, 1);
    assert!(
        gw.get_item(&get_req(tid, "pk-1", "sk-1", true))?
            .item
            .is_some()
    );
    assert_eq!(
        gw.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("pk-1", "sk-1"),
            update: UpdateExpr {
                expression: "SET val = :v".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("u".into()))])
            },
            condition: None,
            return_values: ReturnValues::AllNew
        })?
        .attributes
        .unwrap()["val"],
        AttributeValue::S("u".into())
    );
    // Real CAS enforcement over binary table RPC: stale condition fails with no mutation,
    // matching condition commits once, and a second attempt with the old expectation fails.
    let cas = |val, expected: &str, rv| PutItemReq {
        table_id: tid,
        item: item("pk-1", "sk-1", val),
        condition: Some(ConditionExpr {
            expression: "val = :expected".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":expected".into(),
                AttributeValue::S(expected.into()),
            )]),
        }),
        return_values: rv,
    };
    let get_val = || {
        gw.get_item(&get_req(tid, "pk-1", "sk-1", true))
            .unwrap()
            .item
            .unwrap()["val"]
            .clone()
    };
    assert!(matches!(
        gw.put_item(&cas("stale-write", "hello", ReturnValues::None)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(get_val(), AttributeValue::S("u".into()));
    let matching_cas = cas("cas-committed", "u", ReturnValues::AllOld);
    assert_eq!(
        gw.put_item(&matching_cas)?.attributes.unwrap()["val"],
        AttributeValue::S("u".into())
    );
    assert!(matches!(
        gw.put_item(&matching_cas),
        Err(Error::Conflict(_))
    ));
    assert_eq!(get_val(), AttributeValue::S("cas-committed".into()));
    let mut qreq = query_req(tid, ("pk = :pk", ":pk", "pk-1"), 10, false, None);
    assert_eq!(gw.query(&qreq)?.scanned_count, 1);
    let mut sreq = scan_req(tid, 10, false, None);
    assert_eq!(gw.scan(&sreq)?.scanned_count, 1);
    let before = be.calls.load(Ordering::Relaxed);
    assert_eq!(
        gw.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![tkey("pk-1", "sk-1")],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new()
            }]
        })?
        .tables[0]
            .items
            .len(),
        1
    );
    assert_eq!(be.calls.load(Ordering::Relaxed), before + 1);
    assert!(
        gw.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(item("pk-2", "sk-2", "batch-put"))]
            }]
        })?
        .unprocessed
        .is_empty()
    );
    let del_act = std::sync::Arc::new(TransactWriteAction::Delete {
        table_id: tid,
        key: tkey("pk-2", "sk-2"),
        condition: None,
    });
    assert!(
        gw.transact_write(&TransactWriteReq {
            client_request_token: Some("t1".into()),
            items: vec![del_act.clone()]
        })?
        .committed_at_ms
            > 0
    );
    let deadline = 4_000_000_000_123;
    gw.transact_write_before(
        &TransactWriteReq {
            client_request_token: Some("t2".into()),
            items: vec![del_act.clone()],
        },
        deadline,
    )?;
    assert_eq!(*be.deadlines.lock().unwrap(), [deadline]);
    assert!(
        gw.prepare_transact_item(&PrepareTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(TransactId([3; 16])),
            tx_id: TransactId([3; 16]),
            partition_id: PartitionId(1),
            action: del_act
        })?
        .prepared
    );
    gw.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(TransactId([3; 16])),
        table_id: tid,
        tx_id: TransactId([3; 16]),
        partition_id: PartitionId(1),
    })?;
    gw.abort_transact(&AbortTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(TransactId([4; 16])),
        table_id: tid,
        tx_id: TransactId([4; 16]),
        partition_id: PartitionId(1),
    })?;

    let before = be.calls.load(Ordering::Relaxed);
    let vq = gw.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "emb_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 5,
        nprobe: Some(3),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(be.calls.load(Ordering::Relaxed), before + 1);
    let hq = gw.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("emb_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["rust".into()],
        }),
        top_k: 5,
        nprobe: Some(3),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let mvq = gw.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
        payload_filter: None,
        top_k: 5,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert!(
        vq.probed_lists == 3
            && hq.plan.unwrap().execution_path == ExecutionPath::HybridRrf
            && mvq.plan.unwrap().execution_path == ExecutionPath::MultiVectorMaxSim
    );
    for after_sequence in [0, 1] {
        let poll = PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence,
            limit: 10,
        };
        let before = be.calls.load(Ordering::Relaxed);
        let reply = gw.poll_cdc(&poll)?;
        assert_eq!(be.calls.load(Ordering::Relaxed), before + 1);
        assert_eq!(reply.records.len(), 1);
        assert_eq!(reply, be.poll_cdc(&poll)?);
    }
    assert_eq!(gw.get_table_schema(tid)?, be.schema);
    let totals = srv.rpc_metrics().table_snapshot();
    assert_eq!(totals.read_ops_total, 10);
    assert_eq!(totals.write_ops_total, 11);
    assert_eq!(totals.vector_queries_total, 3);
    assert!(matches!(
        gw.get_table_schema(TableId(2)),
        Err(Error::NotFound)
    ));
    let failed = srv.rpc_metrics().table_snapshot();
    assert_eq!((failed.read_ops_total, failed.read_errors_total), (11, 1));

    let fingerprint = be.schema.incarnation_fingerprint();
    let get = get_req(tid, "pk-1", "sk-1", true);
    let stale = TablePort::with_schema_fences(&gw, &[(tid, fingerprint ^ 1)]).unwrap();
    let before = be.calls.load(Ordering::Relaxed);
    assert!(matches!(
        stale.put_item(&put_req(tid, "pk-1", "sk-1", "denied", ReturnValues::None)),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(stale.get_item(&get), Err(Error::Conflict(_))));
    assert_eq!(be.calls.load(Ordering::Relaxed), before, "unfenced retry");
    let current = TablePort::with_schema_fences(&gw, &[(tid, fingerprint)]).unwrap();
    current.get_item(&get)?;
    assert_eq!(be.calls.load(Ordering::Relaxed), before + 1);
    let (fences, hdr) = ([(tid, fingerprint)], TABLE_WIRE_MAGIC.len() + 1);
    let (rget, oget) = (
        TableRpcRequestRef::GetItem(&get),
        TableRpcRequest::GetItem(get.clone()),
    );
    let ofen = TableRpcRequest::Fenced {
        fences: fences.into(),
        inner: Box::new(oget.clone()),
    };
    let (rg, rf, rp) = (
        encode_rpc_request_ref(rget, &[], false)?,
        encode_rpc_request_ref(rget, &fences, false)?,
        encode_rpc_request_ref(rget, &fences, true)?,
    );
    for (got, want) in [
        (&rg, encode_rpc_request(&oget)?),
        (&rf, encode_rpc_request(&ofen)?),
        (&rp, encode_platform_rpc_request(&ofen)?),
    ] {
        assert_eq!(*got, want);
    }
    let (mut bq, mut br) = (rg.clone(), encode_rpc_response(&TableRpcResponse::Ack)?);
    (bq[hdr], br[hdr]) = (99, 99);
    let mut nest = rf[..rf.len() - (rg.len() - hdr)].to_vec();
    nest.extend_from_slice(&rf[hdr..]);
    for bad in [&bq, &nest] {
        assert!(matches!(decode_rpc_request(bad), Err(Error::Corruption(_))));
    }
    assert!(
        decode_rpc_response(&br).is_err() && GetItemResp::try_from(TableRpcResponse::Ack).is_err()
    );
    let bg = BatchGetReq {
        page_bytes: Some(128),
        tables: vec![],
    };
    assert_eq!(
        TableRpcRequestRef::BatchGet(&bg).response_limit(MAX_WIRE_FRAME_BYTES),
        128
    );
    let empty_f = TableRpcRequest::Fenced {
        fences: vec![],
        inner: Box::new(oget),
    };
    let many_f = vec![(tid, 1); codec::MAX_SCHEMA_FENCES + 1];
    let big = put_req(
        tid,
        "p",
        "s",
        &"x".repeat(MAX_ITEM_BYTES),
        ReturnValues::None,
    );
    for (ok, res) in [
        (false, encode_rpc_request(&empty_f)),
        (false, encode_rpc_request_ref(rget, &many_f, false)),
        (
            false,
            encode_rpc_request_ref(TableRpcRequestRef::PutItem(&big), &[], false),
        ),
        (
            true,
            encode_rpc_request_ref(TableRpcRequestRef::PutItem(&big), &[], true),
        ),
    ] {
        assert_eq!(res.is_ok(), ok);
    }

    assert_eq!(
        (
            gw.get_table_schema_by_name(&TableName::parse("orders")?)?
                .id,
            gw.route_key(tid, b"a")?.id
        ),
        (tid, PartitionId(1))
    );
    assert!(
        gw.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("pk-1", "sk-1"),
            condition: None,
            return_values: ReturnValues::AllOld
        })?
        .attributes
        .is_some()
    );

    // RBAC checks + privileged console/controller ops (only GatewayTable owns user table ops, #797).
    let (creq, sch) = (
        CompactVectorsReq {
            table_id: tid,
            index_name: "emb_idx".into(),
            partition_id: Some(PartitionId(1)),
        },
        schema(tid, "orders"),
    );
    let put_x = put_req(tid, "pk-1", "sk-1", "x", ReturnValues::None);
    let seal0 = SplitSealReq::unconditional(tid, vec![], None);
    for res in [
        gw.compact_vectors(&creq).map(|_| ()),
        gw.find_median_split_key(tid, &[], None).map(|_| ()),
        gw.sync_table_schema(&sch),
        gw.drop_table_schema(tid),
        console.seal_split_range(&seal0).map(|_| ()),
        console.sync_table_schema(&sch),
        csi.get_item(&get).map(|_| ()),
        s3gw.get_item(&get).map(|_| ()),
        s3gw.put_item(&put_x).map(|_| ()),
    ] {
        assert!(matches!(res, Err(Error::Unauthorized)));
    }

    assert_eq!(console.compact_vectors(&creq)?.compacted_vectors, 42);
    ctrl.sync_table_schema(&sch)?;
    let med = ctrl.find_median_split_key(tid, &[], None)?.unwrap();
    let snap = ctrl.export_range_snapshot(tid, &med, None)?;
    let (p1, c1) = ctrl.export_range_snapshot_page(tid, &med, None, None, 4 * 1024 * 1024)?;
    let (p2, c2) =
        ctrl.export_range_snapshot_page(tid, &med, None, c1.as_deref(), 4 * 1024 * 1024)?;
    assert!(c1.is_some() && c2.is_none() && p1 == snap && p2 == snap);
    let purge = |op_id| SplitPurgeReq {
        table_id: tid,
        keep_start_pk: vec![],
        keep_end_pk: Some(med.clone()),
        after_row_key: None,
        op_id,
    };
    for res in [
        ctrl.import_range_snapshot(&snap, 0).map(|_| ()),
        ctrl.seal_split_range(&SplitSealReq::unconditional(tid, vec![], Some(med.clone())))
            .map(|_| ()),
        ctrl.purge_fenced_out_split_range(&purge(0)).map(|_| ()),
    ] {
        assert!(matches!(res, Err(Error::InvalidArgument(_))));
    }
    assert_eq!(
        (
            ctrl.import_range_snapshot(&snap, 1)?,
            ctrl.seal_split_range(
                &SplitSealReq::conditional(tid, vec![], Some(med.clone()), 0, 1).with_op_id(1)
            )?,
            ctrl.purge_fenced_out_split_range(&purge(1))?.purged
        ),
        (7, 2, 3)
    );
    ctrl.drop_table_schema(tid)?;

    // The mock returns its own valid schema regardless of the requested identity.
    let spec = TableSpec::from(schema(tid, "other"));
    assert!(matches!(
        ctrl.create_table(&spec),
        Err(Error::Corruption(_))
    ));
    let update =
        TableSchemaUpdate::SetStreamSpecification(be.schema.stream_specification.clone().unwrap());
    assert!(matches!(
        ctrl.update_table_schema(TableId(2), 2, &update),
        Err(Error::Corruption(_))
    ));

    assert!(hits.load(Ordering::Relaxed) > 0);
    deny.store(true, Ordering::Release);
    assert!(matches!(
        gw.get_item(&get_req(tid, "pk-1", "sk-1", false)),
        Err(Error::ResourceExhausted(_))
    ));
    let cs = credits.stats();
    assert!(
        cs.classes[Class::S3 as usize].accepted >= 10
            && cs.classes[Class::Background as usize].accepted >= 5
    );
    let ts = srv.rpc_metrics().table_snapshot();
    assert_eq!(
        (
            ts.partition_splits_total,
            ts.vector_queries_total,
            ts.vector_compacted_delta_total
        ),
        (1, 3, 42)
    );
    srv.shutdown()?;

    // MemTable read_page: pre-filter count/cursor, LSI/sparse/ties, unknown index, segments.
    let mut ms = schema(TableId(77), "mem_scan");
    let mut sort_key = ms.key_schema.partition_key.clone();
    sort_key.name = "lsi".into();
    ms.lsis.push(LocalSecondaryIndex {
        name: "by_lsi".into(),
        sort_key,
        projection: Projection::All,
    });
    ms.gsis.push(GlobalSecondaryIndex {
        name: "by_gsi".into(),
        key_schema: ms.key_schema.clone(),
        projection: Projection::All,
    });
    let clock = contracts_test_support::ManualClock::arc(1_000);
    let mem = contracts_test_support::MemTable::with_clock(clock.clone());
    mem.create_table(&ms)?;
    for (pk, sk, val, lsi) in [
        ("p0", "a", "drop", None),
        ("p0", "b", "keep", None),
        ("p1", "k1", "keep", Some("t2")),
        ("p1", "k2", "keep", None),
        ("p1", "k3", "keep", Some("t1")),
        ("p1", "k4", "keep", Some("t1")),
    ] {
        let mut r = put_req(ms.id, pk, sk, val, ReturnValues::None);
        r.item
            .extend(lsi.map(|l| ("lsi".into(), AttributeValue::S(l.into()))));
        mem.put_item(&r)?;
    }
    let keep = Some(FilterExpr {
        expression: "val = :v".into(),
        expr_attr_names: BTreeMap::from([("#f".into(), "val".into()), ("#o".into(), "lsi".into())]),
        expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("keep".into()))]),
    });
    let s1 = expr::scan_segment(&KeyScalar::String("p1".into()).encode_order_key()?, 2);
    (sreq.table_id, sreq.limit, sreq.filter) = (ms.id, 1, keep.clone());
    sreq.projection_expr = Some("pk, sk".into());
    for (seg, total, want, pk, cur) in [(0, 1, None, "p0", "a"), (s1, 2, Some("k1"), "p1", "k1")] {
        (sreq.segment, sreq.total_segments) = (seg, total);
        let p = mem.scan(&sreq)?;
        let exp = want.map(|s| AttributeValue::S(s.into()));
        assert_eq!(p.items.first().map(|i| &i["sk"]), exp.as_ref());
        assert_eq!(
            (p.scanned_count, p.last_evaluated_key),
            (1, Some(tkey(pk, cur)))
        );
    }
    (qreq.table_id, qreq.limit, qreq.filter) = (ms.id, 1, keep);
    qreq.index_name = Some("by_lsi".into());
    qreq.selection = QuerySelection::Specific(sreq.projection_expr.clone().unwrap());
    qreq.key_condition
        .expr_attr_values
        .insert(":pk".into(), AttributeValue::S("p1".into()));
    for (want, more) in [("k3", true), ("k4", true), ("k1", false)] {
        let p = mem.query(&qreq)?;
        assert_eq!(
            p.items.first().map(|i| &i["sk"]),
            Some(&AttributeValue::S(want.into()))
        );
        assert_eq!((p.scanned_count, p.last_evaluated_key.is_some()), (1, more));
        qreq.exclusive_start_key = p.last_evaluated_key;
    }
    for idx in ["by_lsi", "by_gsi", "missing"] {
        sreq.index_name = Some(idx.into());
        assert!(matches!(mem.scan(&sreq), Err(Error::InvalidArgument(_))));
    }
    (qreq.index_name, qreq.exclusive_start_key) = (sreq.index_name.clone(), None);
    assert!(matches!(mem.query(&qreq), Err(Error::InvalidArgument(_))));
    for (i, c) in [("by_gsi", true), ("by_gsi", false), ("by_lsi", true)] {
        (qreq.index_name, qreq.consistent_read) = (Some(i.into()), c);
        let r = mem.query(&qreq);
        if i == "by_gsi" && c {
            assert!(matches!(r, Err(Error::InvalidArgument(_))));
        } else {
            assert!(r.is_ok());
        }
    }
    (qreq.index_name, qreq.consistent_read) = (None, false);
    qreq.selection = QuerySelection::Specific("#k, #f, #o".into());
    qreq.key_condition.expr_attr_names =
        BTreeMap::from([("#k".into(), "pk".into()), ("#o".into(), "pk".into())]);
    for w in [["lsi", "pk", "val"], ["pk", "sk", "val"]] {
        assert!(mem.query(&qreq)?.items[0].keys().eq(w));
        qreq.expr_attr_names.insert("#o".into(), "sk".into());
    }
    let mut breq = BatchGetReq {
        page_bytes: Some(0),
        tables: vec![BatchGetTableKeys {
            table_id: ms.id,
            keys: ["k1", "k1", "miss", "k2"].map(|s| tkey("p1", s)).into(),
            consistent_read: false,
            projection_expr: Some("pk, sk, val".into()),
            expr_attr_names: BTreeMap::new(),
        }],
    };
    let r = mem.batch_get(&breq);
    assert!(matches!(r, Err(Error::InvalidArgument(_))));
    breq.page_bytes = None;
    let mut resp = mem.batch_get(&breq)?;
    let full = resp.tables[0].items.clone();
    let sks = ["k1", "k1", "k2"].map(|s| AttributeValue::S(s.into()));
    assert!(full.iter().map(|i| &i["sk"]).eq(&sks) && full[0].keys().eq(["pk", "sk", "val"]));
    use codec::{TableRpcResponse::BatchGet as Bg, encode_rpc_response as enc};
    for (range, from) in [(0..1, 1), (1..3, 3)] {
        let (fit, uk) = (&full[range], breq.tables[0].keys[from..].to_vec());
        (resp.tables[0].items, resp.tables[0].unprocessed_keys) = (fit.to_vec(), uk.clone());
        let grant = enc(&Bg(resp))?.len();
        breq.page_bytes = Some(grant as u32);
        resp = mem.batch_get(&breq)?;
        let (t, len) = (&resp.tables[0], enc(&Bg(resp.clone()))?.len());
        assert!(len <= grant && t.items == fit && t.unprocessed_keys == uk);
        breq.tables[0].keys = uk;
    }
    let (t, tx) = (decision::TX_TOKEN_TTL_MS, TransactId([9; 16]));
    let cur = || (mem.snapshot_rows(), mem.row_write_count(ms.id));
    let put = |(s, v, f)| TransactWriteAction::Put {
        table_id: ms.id,
        item: item("p", s, v),
        condition: (f == 1).then(|| ConditionExpr {
            expression: "attribute_exists(pk)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }),
    };
    mem.prepare_transact_item(&PrepareTransactReq {
        decision_id: decision::DecisionId::table(tx),
        tx_id: tx,
        partition_id: PartitionId(1),
        action: Arc::new(put(("lock", "x", 0))),
    })?;
    use TableConflict as Tc;
    for (now, lim, tok, spec, exp) in [
        (0, 0, "t", &[("a", "1", 0)][..], Ok((0, 1))),
        (t - 1, 0, "t", &[("a", "1", 0)], Ok((0, 0))),
        (t - 1, 0, "t", &[("a", "2", 0)], Err(2)),
        (t - 1, t + 50, "t", &[("a", "1", 0)], Ok((0, 1))),
        (t + 50, t + 50, "t", &[("a", "1", 0)], Ok((0, 0))),
        (t + 50, 0, "t", &[("a", "1", 0)], Ok((t + 50, 1))),
        (t, 0, "r1", &[], Err(1)),
        (t, 0, "r2", &[("d", "1", 0), ("d", "2", 1)], Err(1)),
        (t, 0, "r3", &[("lock", "1", 1)], Err(3)),
        (t, 0, "r4", &[("m", "1", 0), ("n", "2", 1)], Err(4)),
        (t, 0, "r4", &[("m", "1", 0), ("n", "2", 0)], Ok((t, 2))),
    ] {
        clock.set_ms(1_000 + now);
        let mut req = TransactWriteReq::untokenized(spec.iter().map(|&x| put(x)).collect());
        req.client_request_token = Some(tok.into());
        let s = cur();
        let got = match match lim {
            0 => mem.transact_write(&req).map(|r| r.committed_at_ms - 1_000),
            b => mem.transact_write_before(&req, 1_000 + b).map(|()| 0),
        } {
            Ok(ts) => Ok((ts, cur().1 - s.1)),
            Err(Error::InvalidArgument(_)) => Err(1),
            Err(x) if Tc::of(&x) == Some(Tc::ClientRequestTokenReused) => Err(2),
            Err(x) if Tc::of(&x) == Some(Tc::ItemLocked) => Err(3),
            Err(Error::Conflict(_)) => Err(4),
            Err(x) => panic!("{tok}: {x:?}"),
        };
        assert!(got == exp && (exp.is_ok() || cur() == s));
    }
    Ok(())
}

#[test]
fn platform_writes_require_platform_transport_and_missing_ddl_counts_once() -> Result<()> {
    use contracts::table::decision::{
        DecisionId, DecisionPort, DecisionReply, DecisionRequest, TestDecisions,
    };
    let certs = TestCerts::new("platform-dispatch")?;
    let server = certs.issue(PeerRole::Agent, "a1")?;
    let controller = certs.issue(PeerRole::Controller, "c1")?;
    let gateway = certs.issue(PeerRole::GatewayTable, "gw1")?;
    let tid = TableId(1);
    let mut plat_schema = schema(tid, platform_specs::AUTH_DENIALS_TABLE);
    plat_schema.incarnation = 42;
    plat_schema.schema_version = 2;
    plat_schema.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::Auth,
    };
    let backend = Arc::new(TableRpcBoundary::with_schema(
        plat_schema,
        ReplicaGroupId([1; 16]),
        PartitionId(1),
    ));
    let srv = server.serve(
        ServerConfig::mtls(mtls_addr()),
        MultiplexServices::default().with_table(
            TableServices::new(backend.clone())
                .with_directory(backend.clone())
                .with_gateway_decisions(Arc::new(TestDecisions::default())),
        ),
    )?;
    let user = controller.table(srv.address())?;
    let platform = controller.table(srv.address())?.with_platform();
    let put = put_req(tid, "pk", "sk", "value", ReturnValues::AllNew);
    assert!(matches!(user.put_item(&put), Err(Error::Unauthorized)));
    let lookup = DecisionRequest::Lookup(DecisionId::table(TransactId([3; 16])));
    let gw = gateway.table(srv.address())?;
    let invalid = DecisionRequest::Lookup(DecisionId::table(TransactId([0; 16])));
    assert!(matches!(gw.decision(&invalid)?, DecisionReply::Rejected));
    assert!(matches!(gw.decision(&lookup)?, DecisionReply::Absent));
    assert!(matches!(
        gw.with_platform().decision(&lookup),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(backend.calls.load(Ordering::Relaxed), 0);
    assert_eq!(backend.inner.row_write_count(tid), 0);
    assert_eq!(platform.put_item(&put)?.attributes, Some(put.item));
    assert_eq!(backend.calls.load(Ordering::Relaxed), 1);
    assert!(matches!(user.list_tables(), Err(Error::InvalidArgument(_))));
    let metrics = srv.rpc_metrics().table_snapshot();
    assert_eq!(
        (metrics.write_ops_total, metrics.write_errors_total),
        (1, 0)
    );
    assert_eq!((metrics.read_ops_total, metrics.read_errors_total), (1, 1));
    srv.shutdown()
}

#[test]
fn pooled_table_client_partition_moved_1_hop_retry_and_controller_table_rpcs() -> Result<()> {
    let certs = TestCerts::new("table-pool-test")?;
    let (a1_c, a2_c, ctrl_c, gw_c) = (
        certs.issue(PeerRole::Agent, "a1")?,
        certs.issue(PeerRole::Agent, "a2")?,
        certs.issue(PeerRole::Controller, "c1")?,
        certs.issue(PeerRole::GatewayTable, "gw1")?,
    );
    let (g1, g2, r1, r2, tid) = (
        ReplicaGroupId([1; 16]),
        ReplicaGroupId([2; 16]),
        ReplicaId([11; 16]),
        ReplicaId([22; 16]),
        TableId(7),
    );
    let (b1, b2) = (
        Arc::new(TableRpcBoundary::new(tid, g1, PartitionId(1))),
        Arc::new(TableRpcBoundary::new(tid, g2, PartitionId(2))),
    );
    let svcs = |b: Arc<TableRpcBoundary>| {
        MultiplexServices::default().with_table(
            TableServices::from_ports(b.clone(), b.clone(), b.clone())
                .with_scan(b.clone())
                .with_directory(b),
        )
    };
    let (srv1, srv2) = (
        a1_c.serve(ServerConfig::mtls(mtls_addr()), svcs(b1.clone()))?,
        a2_c.serve(ServerConfig::mtls(mtls_addr()), svcs(b2.clone()))?,
    );
    let split_key = KeyScalar::String("pk-m".into()).encode_order_key()?;
    *b1.moved.lock().unwrap() = Some(split_key.clone());

    let p = |id, start, end, g, ep| PartitionRange {
        id: PartitionId(id),
        table_id: tid,
        start_key: start,
        end_key: end,
        group_id: g,
        epoch: ep,
    };
    let d1 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![p(1, vec![], None, g1, 1)],
    };
    let d2 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 2,
        partitions: vec![
            p(1, vec![], Some(split_key.clone()), g1, 2),
            p(2, split_key.clone(), None, g2, 2),
        ],
    };
    let mk_ag = |r, n: &str, addr: std::net::SocketAddr| AgentRecord {
        replica_id: r,
        pool_id: "p".into(),
        node_id: n.into(),
        rack: "r1".into(),
        rpc_addr: addr.to_string(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: contracts::agent::NodeState::Active,
        last_heartbeat_ms: 1,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
        disks: Vec::new(),
    };
    let mk_grp = |g, r| ReplicaGroupRecord {
        group_id: g,
        leader_replica: r,
        term: AuthorityTerm(1),
        members: vec![r],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    };
    let (agents, groups) = (
        vec![
            mk_ag(r1, "a1", srv1.address()),
            mk_ag(r2, "a2", srv2.address()),
        ],
        vec![mk_grp(g1, r1), mk_grp(g2, r2)],
    );

    let (dir_calls, desc, mut sch) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        schema(tid, "orders"),
    );
    let mut gk = sch.key_schema.clone();
    (gk.partition_key.name, gk.sort_key) = ("gpk".into(), None);
    sch.gsis.push(GlobalSecondaryIndex {
        name: "gsi1".into(),
        key_schema: gk,
        projection: Projection::All,
    });
    let state = Arc::new((
        dir_calls.clone(),
        sch.clone(),
        d1.clone(),
        d2.clone(),
        split_key.clone(),
        agents,
        groups.clone(),
        desc.clone(),
    ));
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let st = state.clone();
        Box::pin(async move {
            let (dc, sc, d1, d2, sk, ag, gr, ds) = &*st;
            let ok = |v: Vec<u8>| ControllerHttpResponse::json(200, v);
            macro_rules! ctrl_route {
                ($ty:ty, |$p:ident| $resp:expr) => {{
                    let $p: $ty = serde_json::from_slice(&req.body).unwrap();
                    $p.validate().unwrap();
                    ok(serde_json::to_vec(&$resp).unwrap())
                }};
            }
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts_test_support::watch_delta_snapshot_body(&req.body, 2, ag, gr)
                        .unwrap(),
                ),
                "/v1/ctrl/tables/create" => ctrl_route!(CreateTableRequest, |p| CreateTableReply {
                    schema: p.spec.into_schema(d1.table_id),
                    directory: d1.clone(),
                }),
                "/v1/ctrl/tables/describe" => {
                    if ds.fetch_add(1, Ordering::Relaxed) >= 99 {
                        return ControllerHttpResponse::json(503, vec![]);
                    }
                    ctrl_route!(DescribeTableRequest, |_p| DescribeTableReply {
                        schema: sc.clone(),
                        directory: d2.clone(),
                    })
                }
                "/v1/ctrl/tables/list" => ctrl_route!(ListTablesRequest, |_p| ListTablesReply {
                    tables: vec![sc.clone()],
                    last_evaluated_table_name: None,
                }),
                "/v1/ctrl/tables/delete" => {
                    ctrl_route!(DeleteTableRequest, |_p| DeleteTableReply {
                        deleted: true,
                        table_id: tid,
                        table_name: "orders".into(),
                    })
                }
                "/v1/ctrl/tables/directory" => {
                    dc.fetch_add(1, Ordering::Relaxed);
                    ctrl_route!(TableDirectoryRequest, |_p| d2)
                }
                "/v1/ctrl/tables/split" => {
                    ctrl_route!(SplitPartitionRequest, |_p| SplitPartitionReply {
                        table_id: tid,
                        epoch: 2,
                        split_key: sk.clone(),
                        lower_partition: d2.partitions[0].clone(),
                        upper_partition: d2.partitions[1].clone(),
                        directory: d2.clone(),
                    })
                }
                "/v1/ctrl/tables/compact" => {
                    ctrl_route!(CompactVectorsReq, |_p| CompactVectorsResp {
                        compacted_vectors: 19,
                        segment_bytes: 4096,
                    })
                }
                _ => ControllerHttpResponse::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(mtls_addr()),
        MultiplexServices::default().with_controller_api(handler),
        &ctrl_c.cert_pem,
        &ctrl_c.key_pem,
        &certs.ca_pem,
    )?;
    let ctrl_cli = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &certs.ca_pem,
        &gw_c.cert_pem,
        &gw_c.key_pem,
    )?;

    assert_eq!(
        (
            ctrl_cli
                .create_table(&CreateTableRequest {
                    spec: sch.clone().into(),
                    initial_partitions: 1,
                })?
                .directory
                .epoch,
            ctrl_cli
                .describe_table(&DescribeTableRequest::by_name("orders"))?
                .schema
                .id,
            ctrl_cli
                .list_tables(&ListTablesRequest::default())?
                .tables
                .len(),
            ctrl_cli
                .split_partition(&SplitPartitionRequest {
                    table_id: tid,
                    partition_id: PartitionId(1),
                    split_key: Some(split_key),
                    expected_epoch: Some(1),
                })?
                .epoch,
            ctrl_cli
                .compact_table_vectors(&CompactVectorsReq {
                    table_id: tid,
                    index_name: "emb_idx".into(),
                    partition_id: Some(PartitionId(1)),
                })?
                .compacted_vectors,
            ctrl_cli
                .delete_table(&DeleteTableRequest::by_id(tid))?
                .deleted,
        ),
        (1, tid, 1, 2, 19, true)
    );

    let pool = AgentPool::new(
        vec![AgentEndpoint {
            node_id: "a1".into(),
            replica_id: Some(r1),
            address: srv1.address(),
            is_primary: true,
            ready: true,
        }],
        AgentPoolConfig::mtls(&certs.ca_pem, &gw_c.cert_pem, &gw_c.key_pem)?,
    )?;
    pool.replace_group_leaders(1, &groups[..1])?;
    let pooled = pool.pooled_table_with_controller(ctrl_cli);
    pooled.put_cached_schema(sch)?;
    pooled.put_cached_directory(d1.clone())?;

    for (pk, val, cr, b2_calls) in [("pk-z", "upper", true, 1), ("pk-a", "lower", false, 2)] {
        pooled.put_item(&put_req(tid, pk, "sk-1", val, ReturnValues::None))?;
        assert_eq!(
            (
                dir_calls.load(Ordering::Relaxed),
                pooled.cached_directory(tid).unwrap().epoch,
                b2.calls.load(Ordering::Relaxed),
            ),
            (1, 2, b2_calls)
        );
        let got = pooled
            .get_item(&get_req(tid, pk, "sk-1", cr))?
            .item
            .unwrap();
        assert_eq!(got["val"], AttributeValue::S(val.into()));
    }
    assert_eq!(
        (
            dir_calls.load(Ordering::Relaxed),
            b2.calls.load(Ordering::Relaxed)
        ),
        (1, 2)
    );
    let bg_t = BatchGetTableKeys {
        table_id: tid,
        keys: ["pk-a", "pk-z"].map(|pk| tkey(pk, "sk-1")).into(),
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let bg_r = BatchGetReq {
        page_bytes: None,
        tables: vec![bg_t],
    };
    assert_eq!(pooled.batch_get(&bg_r)?.tables[0].items.len(), 2);

    let pk_of = TableRpcBoundary::pk;
    let load = |a: &AtomicUsize| a.load(Ordering::Relaxed);
    for (d, ops_s, q1, q2, unp, cnt, rd, rs) in [
        (&d1, "b", "", "", "", "1", 0, 0),
        (&d1, "y", "mv", "", "", "2", 1, 1),
        (&d1, "y,-b", "mv", "", "", "2,2", 1, 1),
        (&d2, "b,y", "mv", "mv", "", "2,2", 1, 1),
        (&d2, "y,b,z,c", "pk-c", "mv,pk-y", "y,c", "2,1,2,1", 1, 1),
        (&d2, "b,y", "-", "mv,mv", "!", "1,2", 1, 1),
        (&d2, "b,y", "-", "unk", "!", "1,1", 0, 1),
        (&d2, "b,y", "-", "bad", "!", "1,1", 0, 1),
    ] {
        pooled.clear_cache();
        dir_calls.store(0, Ordering::Relaxed);
        desc.store(0, Ordering::Relaxed);
        for (b, q) in [(&b1, q1), (&b2, q2)] {
            let mut c = b.ctl.lock().unwrap();
            *c = Default::default();
            for s in q.split(',').filter(|s| !s.is_empty()) {
                c.0.push(if s == "-" { "" } else { s });
            }
        }
        pooled.put_cached_directory(d.clone())?;
        let mut ops = vec![];
        for s in ops_s.split(',') {
            let k = format!("pk-{}", s.trim_start_matches('-'));
            ops.push(if s.starts_with('-') {
                BatchWriteOp::Delete(tkey(&k, "sk-1"))
            } else {
                BatchWriteOp::Put(item(&k, "sk-1", &k))
            });
        }
        let mut got = vec![];
        let res = pooled.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        });
        match res {
            Ok(r) => {
                for o in r.unprocessed.into_iter().flat_map(|t| t.ops) {
                    if let BatchWriteOp::Put(i) = o {
                        got.push(pk_of(&i)[3..].to_owned());
                    }
                }
            }
            Err(_) => got.push("!".into()),
        }
        let tr = [
            b1.ctl.lock().unwrap().1.clone(),
            b2.ctl.lock().unwrap().1.clone(),
        ]
        .concat();
        let mut cs = vec![];
        for s in ops_s.split(',') {
            let tag = s
                .strip_prefix('-')
                .map_or_else(|| format!("P:pk-{s}"), |k| format!("D:String(\"pk-{k}\")"));
            cs.push(tr.iter().filter(|x| **x == tag).count().to_string());
        }
        assert_eq!(
            (got.join(","), cs.join(","), load(&dir_calls), load(&desc)),
            (unp.into(), cnt.into(), rd, rs)
        );
    }
    for (b, pk) in [(&b1, "pk-a"), (&b1, "pk-b"), (&b2, "pk-y"), (&b2, "pk-z")] {
        b.inner
            .put_item(&put_req(tid, pk, "sk-1", pk, ReturnValues::None))?;
    }
    let mut sr = scan_req(tid, 2, true, None);
    let mut qr = query_req(tid, ("gpk = :v", ":v", "g1"), 2, true, None);
    for (m, lim, excl, proj, exp) in [
        (0, 2, "!", false, "a,b,y,z"),
        (1, 2, "!", false, "a,b,y,z"),
        (2, 2, "!", false, "z,y,b,a"),
        (0, 2, "pk-a,pk-b", true, "y,z"),
        (1, 2, "pk-b", true, "a,y,z"),
        (1, 2, "pk-a,pk-b", true, "y,z"),
        (2, 2, "pk-y", true, "z,b,a"),
        (2, 2, "pk-y,pk-z", true, "b,a"),
        (1, 1, "pk-a", true, "b,y,z"),
        (0, 3, "pk-b", true, "a,y,z"),
        (0, 2, "pk-b", true, "a,y,z"),
    ] {
        let f = Some(FilterExpr {
            expression: "pk <> :x0".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: excl
                .split(',')
                .enumerate()
                .map(|(i, p)| (format!(":x{i}"), AttributeValue::S(p.into())))
                .collect(),
        });
        let p = proj.then(|| "val".into());
        (sr.limit, sr.filter, sr.projection_expr) = (lim, f.clone(), p.clone());
        (qr.limit, qr.filter, qr.selection) =
            (lim, f, p.map(QuerySelection::Specific).unwrap_or_default());
        for b in [&b1, &b2] {
            *b.ctl.lock().unwrap() = Default::default();
        }
        let (mut esk, mut got, mut sc, mut pg) = (None, vec![], 0, 0);
        loop {
            let (its, last, n) = if m == 0 {
                sr.exclusive_start_key = esk;
                let r = pooled.scan(&sr)?;
                (r.items, r.last_evaluated_key, r.scanned_count)
            } else {
                qr.exclusive_start_key = esk;
                qr.scan_index_forward = m == 1;
                let r = pooled.query(&qr)?;
                (r.items, r.last_evaluated_key, r.scanned_count)
            };
            assert!(n <= lim && its.iter().all(|i| !proj || !i.contains_key("pk")));
            if pg == 0 && lim == 2 {
                let (other, cur) = if m == 2 { (&b1, "pk-y") } else { (&b2, "pk-b") };
                assert!(other.ctl.lock().unwrap().1.is_empty());
                assert_eq!(last, Some(tkey(cur, "sk-1")));
            }
            sc += n;
            pg += 1;
            got.extend(its.iter().filter_map(|i| match i.get("val") {
                Some(AttributeValue::S(v)) => Some(v[3..].to_owned()),
                _ => None,
            }));
            if let Some(k) = last {
                esk = Some(k);
            } else {
                break;
            }
        }
        assert_eq!((got.join(","), sc), (exp.into(), 4));
        assert!(
            [&b1, &b2]
                .iter()
                .all(|b| b.ctl.lock().unwrap().1.iter().all(|s| s == "R:true"))
        );
    }
    (
        sr.exclusive_start_key,
        qr.exclusive_start_key,
        qr.scan_index_forward,
        qr.index_name,
    ) = (None, None, true, Some("gsi1".into()));
    let gk = KeyScalar::String("g1".into()).encode_order_key()?;
    let gsi_p = gsi_partition_index("gsi1", &gk, 2)?;
    for (f1, f2, ds, want_ok, want_b2) in [
        (1, 0, 0, true, 0),
        (3, 0, 0, false, 0),
        (2, 0, 99, false, 0),
        (0, 4, 0, false, 1),
    ] {
        for (b, fl) in [(&b1, f1), (&b2, f2)] {
            *b.ctl.lock().unwrap() = (vec![], vec![], fl);
        }
        sr.limit = if f2 == 4 { 3 } else { 2 };
        desc.store(ds, Ordering::Relaxed);
        pooled.invalidate_schema(tid);
        let r = pooled.scan(&sr);
        assert_eq!(
            (r.is_ok(), b2.ctl.lock().unwrap().1.len()),
            (want_ok, want_b2)
        );
        if f1 == 1 {
            assert_eq!(r?.last_evaluated_key, Some(tkey("pk-b", "sk-1")));
        } else if f2 == 4 {
            assert!(matches!(r, Err(Error::InvalidArgument(m)) if m == "peer-err"));
        }
    }
    desc.store(0, Ordering::Relaxed);
    let fingerprint = b1.schema.incarnation_fingerprint();
    for (fence, want_calls) in [(fingerprint, 2), (fingerprint ^ 1, 0)] {
        for b in [&b1, &b2] {
            *b.ctl.lock().unwrap() = Default::default();
        }
        let fenced = TableScanPort::with_schema_fences(&pooled, &[(tid, fence)]).unwrap();
        let r = fenced.scan(&sr);
        let calls: usize = [&b1, &b2]
            .map(|b| b.ctl.lock().unwrap().1.len())
            .iter()
            .sum();
        assert_eq!((r.is_ok(), calls), (want_calls > 0, want_calls), "{r:?}");
    }
    for b in [&b1, &b2] {
        b.ctl.lock().unwrap().1.clear();
    }
    desc.store(99, Ordering::Relaxed);
    pooled.invalidate_schema(tid);
    assert!(
        pooled.query(&qr).is_err()
            && [&b1, &b2]
                .iter()
                .all(|b| b.ctl.lock().unwrap().1.is_empty())
    );
    desc.store(0, Ordering::Relaxed);
    pooled.query(&qr)?;
    assert_eq!([&b1, &b2][gsi_p].ctl.lock().unwrap().1.len(), 1);

    ctrl_srv.shutdown()?;
    srv1.shutdown()?;
    srv2.shutdown()
}

#[test]
fn batch_get_reply_ceiling_follows_the_status() -> Result<()> {
    let certs = TestCerts::new("table-page-grant")?;
    let server = certs.issue(PeerRole::Agent, "a1")?;
    let gateway = certs.issue(PeerRole::GatewayTable, "gw1")?;
    let (tid, gid) = (TableId(1), ReplicaGroupId([1; 16]));
    let be = Arc::new(TableRpcBoundary::new(tid, gid, PartitionId(1)));
    let services = TableServices::new(be.clone()).with_directory(be.clone());
    let services = MultiplexServices::default().with_table(services);
    let srv = server.serve(ServerConfig::mtls(mtls_addr()), services)?;
    let direct = gateway.table(srv.address())?;
    let pooled = AgentPool::new(
        vec![AgentEndpoint::direct(srv.address())],
        AgentPoolConfig::mtls(&certs.ca_pem, &gateway.cert_pem, &gateway.key_pem)?,
    )?
    .pooled_table();
    be.inner
        .put_item(&put_req(tid, "+pk", "sk", "v", ReturnValues::None))?;
    let page = |pk: &str, grant: usize| BatchGetReq {
        page_bytes: Some(grant as u32),
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: vec![tkey(pk, "sk")],
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    };
    for port in [&direct as &dyn TablePort, &pooled] {
        // A detail past the grant, and the largest one, which fills the error ceiling.
        for len in [129, 2048] {
            let error = port.batch_get(&page(&format!("!{len}"), 128)).unwrap_err();
            assert_eq!(error.kind(), model::ErrorKind::OutcomeUnknown, "{error}");
            assert_eq!(error.message(), Some("u".repeat(len).as_str()));
        }
        assert_eq!(port.batch_get(&page("+pk", 128))?.tables[0].items.len(), 1);
    }
    let reply = TableRpcResponse::BatchGet(direct.batch_get(&page("+pk", 4096))?);
    let len = encode_rpc_response(&reply)?.len();
    assert_eq!(
        direct.batch_get(&page("+pk", len))?.tables[0].items.len(),
        1
    );
    let over = direct.batch_get(&page("+pk", len - 1)).unwrap_err();
    assert_eq!(over.message(), Some("RPC reply exceeds limit"));
    srv.shutdown()
}
