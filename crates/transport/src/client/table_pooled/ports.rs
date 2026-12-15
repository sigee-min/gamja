//! Trait port implementations (`TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`) for [`PooledTableClient`].

use super::PooledTableClient;
use crate::{
    server::TableSplitPort,
    table_2pc::{
        ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver,
        extract_transact_action_key,
    },
};
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use contracts::table::{
    AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
    PlatformTableEnsurePort, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
    PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, StreamConsumerPort, TableId,
    TableMetricsSnapshot, TableName, TablePort, TableScanPort, TableSchema, TransactWriteReq,
    TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
    VectorSearchPort,
};
use model::Result;
use std::{collections::BTreeSet, sync::Arc};

impl DecisionPort for PooledTableClient {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        let group = request.id().and_then(|id| id.authority).map(|a| a.group);
        let send = || {
            let target = self.pool.decision_endpoint(group)?;
            self.client_at(target.address)?.decision(request)
        };
        match send() {
            Err(_)
                if self
                    .refresh_topology()
                    .map_err(crate::table_2pc::decision::unknown)? =>
            {
                send()
            }
            result => result,
        }
        .map_err(crate::table_2pc::decision::unknown)
    }
}

impl Tx2pcResolver for PooledTableClient {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut out = Vec::with_capacity(req.items.len());
        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let schema = self.schema_for(table_id).map_err(Tx2pcError::Request)?;
            let key = extract_transact_action_key(action, &schema)
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let composite = key
                .encode_composite_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            if !seen_keys.insert((table_id, composite)) {
                return Err(Tx2pcError::Validation(
                    "Transaction request cannot include multiple operations on one item".into(),
                ));
            }
            let pk_bytes = key
                .encode_partition_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let dir = self.directory_for(table_id).map_err(Tx2pcError::Request)?;
            let range = dir.locate(&pk_bytes).map_err(Tx2pcError::Request)?;
            let client = self.client_for_range(range).map_err(Tx2pcError::Request)?;
            let port: Arc<dyn TablePort> = client;
            // Platform peers may submit TransactWrite but cannot issue decision RPCs.
            // Let the group's agent authorize the whole request and coordinate its
            // local shards, even when the actions span multiple platform tables.
            let participant_key = if self.is_platform() {
                let group = u128::from_be_bytes(range.group_id.0);
                ((group >> 64) as u64, group as u64)
            } else {
                (table_id.get(), range.id.get())
            };
            out.push(ResolvedTxAction {
                group: Some(range.group_id),
                index,
                table_id,
                partition_id: range.id,
                participant_key,
                port,
            });
        }
        Ok(out)
    }

    fn delivery_port(
        &self,
        p: contracts::table::decision::Participant,
        group: contracts::replication::ReplicaGroupId,
    ) -> Option<Arc<dyn TablePort>> {
        let directory = self.directory_for(p.table).ok()?;
        let range = directory.partitions.iter().find(|r| r.id == p.partition)?;
        if range.group_id != group {
            return None;
        }
        Some(self.client_for_range(range).ok()?)
    }

    fn refresh_directory(&self, table_id: TableId) {
        let _ = PooledTableClient::refresh_directory(self, table_id);
    }
}

impl PooledTableClient {
    /// Branch point mutations and reads enter on the base owner. A branch
    /// secondary query enters once on the inherited index owner.
    pub fn call_branch_table(
        &self,
        request: contracts::table::BranchTableRpcReqRef<'_>,
    ) -> Result<contracts::table::BranchTableRpcResp> {
        use contracts::table::{BranchTableRpcReqRef as Req, BranchTableRpcResp as Resp};
        let send = |client: &super::TableClient| match client.call_branch_table(request)? {
            Resp::Err(error) => Err(error.into_model()),
            reply => Ok(reply),
        };
        if self.controller.is_none() && self.directory_fetcher.is_none() {
            return send(self.primary_client()?.as_ref());
        }
        let (id, key) = match request {
            Req::PutItem { req, .. } => (
                req.table_id,
                self.partition_key_for_item(req.table_id, &req.item)?,
            ),
            Req::UpdateItem { req, .. } => (req.table_id, req.key.encode_partition_key()?),
            Req::DeleteItem { req, .. } => (req.table_id, req.key.encode_partition_key()?),
            Req::GetItem { req, .. } => (req.table_id, req.key.encode_partition_key()?),
            Req::Query { req, .. } => {
                let schema = self.schema_by_id(req.table_id)?;
                if schema.gsis.is_empty() {
                    return send(self.primary_client()?.as_ref());
                }
                if let Some((index, key)) = req.extract_gsi_partition_key_bytes(&schema) {
                    return self.execute_with_dir_retry(req.table_id, |dir| {
                        send(
                            self.client_for_range(dir.locate_gsi(index, &key)?)?
                                .as_ref(),
                        )
                    });
                }
                let key = req
                    .extract_base_partition_key_bytes(&schema)
                    .ok_or_else(|| {
                        model::Error::InvalidArgument("missing query partition key".into())
                    })?;
                (req.table_id, key)
            }
            _ => return send(self.primary_client()?.as_ref()),
        };
        if self.schema_by_id(id)?.gsis.is_empty() {
            return send(self.primary_client()?.as_ref());
        }
        self.execute_for_key(id, &key, send)
    }
}

impl TablePort for PooledTableClient {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        req.validate_with_limit(self.max_item_bytes())?;
        match self.partition_key_for_item(req.table_id, &req.item) {
            Ok(pk_bytes) => self.execute_for_key(req.table_id, &pk_bytes, |c| c.put_item(req)),
            Err(e) if self.is_platform() => Err(e),
            Err(_) => self.execute_primary_with_retry(req.table_id, |c| c.put_item(req)),
        }
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        req.validate()?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.get_item(req))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        req.validate_with_limit(self.max_item_bytes())?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.update_item(req))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        req.validate()?;
        let pk_bytes = req.key.encode_partition_key()?;
        self.execute_for_key(req.table_id, &pk_bytes, |c| c.delete_item(req))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        req.validate()?;
        self.execute_query(req)
    }

    fn batch_get_snapshot(
        &self,
        entry: &contracts::table::BatchGetTableKeys,
    ) -> Result<BatchGetResp> {
        let req = BatchGetReq {
            tables: vec![entry.clone()],
            page_bytes: None,
        };
        req.validate()?;
        let dir = self.directory_for(entry.table_id)?;
        let first = entry.keys.first().ok_or(model::Error::NotFound)?;
        let range = dir.locate(&first.encode_partition_key()?)?;
        for key in &entry.keys[1..] {
            if dir.locate(&key.encode_partition_key()?)?.id != range.id {
                return Err(model::Error::resource_exhausted(
                    "snapshot spans table partitions",
                ));
            }
        }
        // The engine checks the split fence on its snapshot. A move or
        // partial response cannot be repaired from another peer.
        self.client_for_range(range)?.batch_get(&req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        self.execute_batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate_with_limit(self.max_item_bytes())?;
        self.execute_batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let limit = self.max_item_bytes();
        req.validate_with_limit(limit)?;
        match Table2pcCoordinator::execute_with_limit(self, req, limit) {
            Ok(resp) => Ok(resp),
            Err(Tx2pcError::Request(model::Error::InvalidArgument(msg)))
                if !self.is_platform()
                    && msg.contains("partition directory service is not mounted") =>
            {
                self.primary_client()?.transact_write(req)
            }
            Err(err) => Err(err.into_model_error()),
        }
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        let limit = self.max_item_bytes();
        if !self.is_platform() {
            return Table2pcCoordinator::execute_before(self, req, limit, before_ms);
        }
        // Route only the first key. The receiving owner authorizes the
        // complete request and resolves every participant before prepare.
        req.validate_with_limit(limit)?;
        let first = req
            .items
            .first()
            .ok_or_else(|| model::Error::invalid_input("items", "empty transaction"))?;
        let id = first.table_id();
        let schema = self.schema_for(id)?;
        let key = extract_transact_action_key(first, &schema)?;
        self.execute_for_key(id, &key.encode_partition_key()?, |owner| {
            owner.transact_write_before(req, before_ms)
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        req.validate_with_limit(self.max_item_bytes())?;
        let table_id = req.action.table_id();
        self.execute_for_partition(table_id, req.partition_id, |c| c.prepare_transact_item(req))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        req.validate()?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.commit_transact(req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        req.validate()?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.abort_transact(req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        if !self.is_platform() {
            return self.primary_client()?.table_metrics(table_id);
        }
        // A validated one-partition directory covers the entire keyspace.
        // Counts from separate snapshots cannot establish a table total.
        let before = self.refresh_directory(table_id)?;
        let [owner] = before.partitions.as_slice() else {
            return Err(model::Error::resource_exhausted(
                "platform inventory spans partitions",
            ));
        };
        let metrics = self.client_for_range(owner)?.table_metrics(table_id)?;
        if metrics.table_id != table_id {
            return Err(model::Error::corruption(
                "platform inventory table mismatch",
            ));
        }
        if self.refresh_directory(table_id)? != before {
            return Err(model::Error::resource_exhausted(
                "platform inventory placement changed",
            ));
        }
        Ok(metrics)
    }
}

impl TableScanPort for PooledTableClient {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        req.validate()?;
        self.execute_scan(req)
    }
}

impl VectorSearchPort for PooledTableClient {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        if let Some(pk) = &req.partition_key
            && let Ok(schema) = self.schema_for(req.table_id)
            && let Ok(scalar) = pk.as_key_scalar(schema.key_schema.partition_key.kind)
            && let Ok(pk_bytes) = scalar.encode_order_key()
        {
            return self.execute_for_key(req.table_id, &pk_bytes, |c| c.vector_query(req));
        }
        self.execute_vector_query_fanout(req)
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        req.validate()?;
        if let Some(pid) = req.partition_id {
            return self.execute_for_partition(req.table_id, pid, |c| c.compact_vectors(req));
        }
        self.execute_primary_with_retry(req.table_id, |c| c.compact_vectors(req))
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        self.execute_hybrid_query(req)
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        self.execute_multi_vector_query(req)
    }
}

impl StreamConsumerPort for PooledTableClient {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.poll_cdc(req))
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        req.validate_with_limit(self.max_item_bytes())?;
        self.execute_for_partition(req.table_id, req.partition_id, |c| c.apply_gsi_batch(req))
    }
}

impl PartitionDirectoryPort for PooledTableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        let schema = self.schema_by_id(table_id)?;
        Ok((*schema).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let schema = self.schema_by_name(name)?;
        Ok((*schema).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let dir = self.refresh_directory(table_id)?;
        Ok((*dir).clone())
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.directory_for(table_id)?;
        dir.locate(pk_bytes).cloned()
    }
}

impl TableSplitPort for PooledTableClient {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.find_median_split_key(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.export_range_snapshot(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.execute_for_key(table_id, start_pk, |c| {
            c.export_range_snapshot_page(table_id, start_pk, end_pk, after_key, max_page_bytes)
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        self.primary_client()?.import_range_snapshot(bytes, op_id)
    }

    fn seal_split_range(&self, req: &contracts::table::SplitSealReq) -> Result<u64> {
        self.execute_for_key(req.table_id, &req.start_pk, |c| c.seal_split_range(req))
    }

    fn purge_fenced_out_split_range(
        &self,
        req: &contracts::table::SplitPurgeReq,
    ) -> Result<contracts::table::SplitPurgePage> {
        self.execute_for_key(req.table_id, &req.keep_start_pk, |c| {
            c.purge_fenced_out_split_range(req)
        })
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        self.primary_client()?.sync_table_schema(schema)
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        self.invalidate_table(table_id);
        self.primary_client()?.drop_table_schema(table_id)
    }
}

impl PlatformTableEnsurePort for PooledTableClient {
    fn ensure_platform_tables(
        &self,
        req: &contracts::table::EnsurePlatformTablesRequest,
    ) -> Result<contracts::table::EnsurePlatformTablesReply> {
        Self::ensure_platform_tables(self, req)
    }
}
