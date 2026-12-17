//! Four independent durable table shards for ESM restart and lease takeover tests.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, CommitTransactReq, DeleteItemReq,
        DeleteItemResp, EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq,
        GetItemResp, MAX_PLATFORM_ITEM_BYTES, PartitionDirectoryPort, PartitionDirectorySnapshot,
        PartitionId, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
        TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactId, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
        platform_specs::{ESM_BY_POLL_STATE_INDEX, function_platform_table_specs},
    },
};
use model::{
    Error, Result,
    cdc::Sketch,
    fs::{atomic_write, read_bounded},
    time::now_ms,
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;
const SHARD_SIZE_BYTES: u64 = 32 * 1024 * 1024;
const FUNCTIONS_TABLE: TableId = TableId(1);
const ALIASES_TABLE: TableId = TableId(3);

type TransactionGate = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

/// File-backed extents keep large TableEngine rows readable after reopening the fixture.
struct TestSlab(PathBuf);

impl SlabPort for TestSlab {
    fn put(&self, bytes: &[u8]) -> Result<ExtentPtr> {
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let slab_id = SlabId(u64::from_le_bytes(random).max(1));
        atomic_write(&self.0.join(slab_id.to_string()), bytes, None)?;
        Ok(ExtentPtr {
            content_id: ContentId::from_bytes(bytes),
            slab_id,
            byte_offset: 0,
            stored_len: bytes.len() as u32,
            raw_len: bytes.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(bytes, _)| self.put(bytes)).collect()
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        unreachable!("the fixture uses the point and batch extent APIs")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        unreachable!("the fixture uses the point and batch extent APIs")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        unreachable!("the fixture does not pin extents")
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        read_bounded(&self.0.join(ptr.slab_id.to_string()), ptr.raw_len as usize).map(Bytes::from)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|ptr| self.get(ptr)).collect()
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        // Keep extents available to older snapshots until the test directory is removed.
        Ok(())
    }
    fn compact(&self) -> Result<CompactReport> {
        unreachable!("the fixture does not compact extents")
    }
}

#[derive(Clone)]
pub(super) struct ShardedEsmTables {
    pub(super) decisions: Arc<contracts::table::decision::TestDecisions>,
    engines: Arc<[TableEngine; SHARD_COUNT]>,
    lose_next_put_ack: Arc<AtomicBool>,
    pub(super) unprojected_discovery_queries: Arc<AtomicUsize>,
    pub(super) alias_rows_read: Arc<AtomicUsize>,
    next_transaction_gate: Arc<parking_lot::Mutex<Option<TransactionGate>>>,
    check_functions_last: bool,
}

impl ShardedEsmTables {
    pub(super) fn open(dir: &Path, lose_next_put_ack: Arc<AtomicBool>) -> Self {
        let slab = Arc::new(TestSlab(dir.join("slab")));
        std::fs::create_dir_all(&slab.0).unwrap();
        Self::open_with(dir, slab, lose_next_put_ack, false)
    }

    pub(super) fn open_inline(dir: &Path) -> Arc<Self> {
        Arc::new(Self::open_with(
            dir,
            Arc::new(contracts::test_support::InlineOnly),
            Arc::default(),
            true,
        ))
    }

    fn open_with(
        dir: &Path,
        slab: Arc<dyn SlabPort>,
        lose_next_put_ack: Arc<AtomicBool>,
        check_functions_last: bool,
    ) -> Self {
        let decisions = Arc::new(contracts::table::decision::TestDecisions::default());
        let engines = std::array::from_fn(|shard| {
            let path = dir.join(format!("shard-{shard}.img"));
            let group = if path.exists() {
                Group::open(&[path]).unwrap()
            } else {
                Group::create_image(path, SHARD_SIZE_BYTES).unwrap()
            };
            let engine = TableEngine::new(
                Arc::new(Store::new(group, Limits::default()).unwrap()),
                slab.clone(),
            );
            engine.attach_decisions(decisions.clone()).unwrap();
            engine
        });
        let tables = Self {
            decisions,
            engines: Arc::new(engines),
            lose_next_put_ack,
            unprojected_discovery_queries: Arc::default(),
            alias_rows_read: Arc::default(),
            next_transaction_gate: Arc::default(),
            check_functions_last,
        };
        for (index, spec) in function_platform_table_specs().iter().enumerate() {
            let id = TableId(index as u64 + 1);
            let engine = tables.engine(id);
            let schema = spec.to_table_schema(id, now_ms()).unwrap();
            match engine.get_table_schema(id) {
                Err(Error::NotFound) => engine.create_table(&schema).unwrap(),
                result => assert!(spec.matches_existing(&result.unwrap())),
            }
        }
        tables
    }

    pub(super) fn block_next_transaction(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, wait_entered) = tokio::sync::oneshot::channel();
        let (release, wait_release) = std::sync::mpsc::channel();
        *self.next_transaction_gate.lock() = Some((entered, wait_release));
        (wait_entered, release)
    }

    pub(super) fn client(self) -> PlatformTableClient {
        let tables = Arc::new(self);
        PlatformTableClient::new(tables.clone(), tables)
    }

    pub(super) fn engine(&self, table: TableId) -> &TableEngine {
        &self.engines[(table.get() as usize - 1) % SHARD_COUNT]
    }
}

impl PartitionDirectoryPort for ShardedEsmTables {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        PartitionDirectoryPort::get_table_schema(self.engine(id), id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let index = function_platform_table_specs()
            .iter()
            .position(|spec| spec.name == name.as_str())
            .ok_or(Error::NotFound)?;
        self.get_table_schema(TableId(index as u64 + 1))
    }

    fn get_directory(&self, _: TableId) -> Result<PartitionDirectorySnapshot> {
        unreachable!("the fixture addresses its shards directly")
    }

    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
        unreachable!("the fixture addresses its shards directly")
    }
}

impl PlatformTableEnsurePort for ShardedEsmTables {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let specs = function_platform_table_specs();
        let mut tables = Vec::new();
        for spec in &req.tables {
            let index = specs
                .iter()
                .position(|entry| entry.name == spec.name)
                .unwrap();
            tables.extend(
                self.engines[index % SHARD_COUNT]
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?
                    .tables,
            );
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

impl contracts::test_support::TestTablePort for ShardedEsmTables {
    fn unexpected_call(&self) -> model::Error {
        unreachable!()
    }
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let response = self.engine(req.table_id).put_item(req)?;
        if self.lose_next_put_ack.swap(false, Ordering::SeqCst) {
            assert!(
                req.condition.is_some(),
                "schedule claim must be conditional"
            );
            return Err(Error::OutcomeUnknown(
                "schedule claim acknowledgement lost".into(),
            ));
        }
        Ok(response)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.engine(req.table_id).get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.engine(req.table_id).update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.engine(req.table_id).delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if req.index_name.as_deref() == Some(ESM_BY_POLL_STATE_INDEX)
            && req.projection_expr.is_none()
        {
            self.unprojected_discovery_queries
                .fetch_add(1, Ordering::SeqCst);
        }
        let resp = self.engine(req.table_id).query(req)?;
        if req.table_id == ALIASES_TABLE {
            self.alias_rows_read
                .fetch_add(resp.items.len(), Ordering::SeqCst);
        }
        Ok(resp)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let mut tables = Vec::new();
        for entry in &req.tables {
            tables.extend(
                self.engine(entry.table_id)
                    .batch_get(&BatchGetReq {
                        page_bytes: None,
                        tables: vec![entry.clone()],
                    })?
                    .tables,
            );
        }
        Ok(BatchGetResp { tables })
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let gate = self.next_transaction_gate.lock().take();
        if let Some((entered, release)) = gate {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
        assert!(
            !self.lose_next_put_ack.load(Ordering::SeqCst),
            "schedule claim must use a single PutItem",
        );
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let first = req.items[0].table_id();
        if req.items.iter().all(|action| action.table_id() == first) {
            return self.engine(first).transact_write(req);
        }
        if self.check_functions_last && req.items.iter().any(|a| a.table_id() == FUNCTIONS_TABLE) {
            assert_eq!(req.items.last().unwrap().table_id(), FUNCTIONS_TABLE);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let tx_id = TransactId(id);
        self.decisions.reserve_group(
            tx_id,
            req.items
                .iter()
                .enumerate()
                .map(|(i, a)| contracts::table::decision::Participant {
                    table: a.table_id(),
                    partition: PartitionId(i as u64 + 1),
                    action: tx_id,
                })
                .collect(),
        );
        let mut prepared = Vec::new();
        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let engine = self.engine(table_id);
            let partition_id = PartitionId(index as u64 + 1);
            if let Err(error) = engine.prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                tx_id,
                partition_id,
                action: action.clone(),
            }) {
                self.decisions
                    .finish(tx_id, contracts::table::decision::Outcome::Abort);
                for (t_id, p_id) in prepared {
                    self.engine(t_id).abort_transact(&AbortTransactReq {
                        decision_id: contracts::table::decision::DecisionId::table(tx_id),
                        tx_id,
                        table_id: t_id,
                        partition_id: p_id,
                    })?;
                }
                return Err(error);
            }
            prepared.push((table_id, partition_id));
        }
        self.decisions
            .finish(tx_id, contracts::table::decision::Outcome::Commit);
        for (table_id, partition_id) in prepared {
            self.engine(table_id).commit_transact(&CommitTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                tx_id,
                table_id,
                partition_id,
            })?;
        }
        Ok(TransactWriteResp {
            committed_at_ms: now_ms(),
        })
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine(table_id).table_metrics(table_id)
    }
}
contracts::test_support::impl_table_port!(ShardedEsmTables);
