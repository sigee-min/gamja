//! Trait port implementations (`TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`) for [`PooledTableClient`].

use super::PooledTableClient;
use crate::{
    client::table::rpc_cap,
    server::TableSplitPort,
    table_2pc::{
        ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver,
        extract_transact_action_key,
    },
};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CompactVectorsReq,
    CompactVectorsResp, HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
    PartitionRange, PlatformTableEnsurePort, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableId, TableKey, TableMetricsSnapshot, TableName, TablePort,
    TableRpcRequestRef, TableRpcResponse, TableScanPort, TableSchema, TransactWriteReq,
    TransactWriteResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    decision::{DecisionPort, DecisionReply, DecisionRequest},
    encode_rpc_request_ref,
};
use model::Result;
use std::{cell::Cell, collections::BTreeSet, sync::Arc};

enum Point<'a> {
    Item(&'a Item),
    Key(&'a TableKey),
    Partition(PartitionId),
}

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
            let port: Arc<dyn TablePort> =
                self.client_for_range(range).map_err(Tx2pcError::Request)?;
            // Platform peers submit TransactWrite without issuing decision RPCs; group by ReplicaGroupId.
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
        let dir = self.directory_for(p.table).ok()?;
        let range = dir
            .partitions
            .iter()
            .find(|r| r.id == p.partition && r.group_id == group)?;
        Some(self.client_for_range(range).ok()?)
    }

    fn refresh_directory(&self, table_id: TableId) {
        let _ = PooledTableClient::refresh_directory(self, table_id);
    }
}

impl PooledTableClient {
    fn send_routed<T: TryFrom<TableRpcResponse, Error = model::Error>>(
        &self,
        req: TableRpcRequestRef<'_>,
        route: impl FnOnce(&dyn Fn(&super::TableClient) -> Result<T>) -> Result<T>,
    ) -> Result<T> {
        let platform = self.is_platform();
        let limit = req.response_limit(rpc_cap(platform));
        let frame = Cell::new(Some(encode_rpc_request_ref(req, &[], platform)?));
        route(&|client| {
            let bytes = match frame.take() {
                Some(b) => b,
                None => encode_rpc_request_ref(req, &[], platform)?,
            };
            client.call_encoded(bytes, limit)
        })
    }

    fn send_point<T: TryFrom<TableRpcResponse, Error = model::Error>>(
        &self,
        req: TableRpcRequestRef<'_>,
        table_id: TableId,
        point: Point<'_>,
    ) -> Result<T> {
        self.send_routed(req, |send| match point {
            Point::Item(item) => match self.partition_key_for_item(table_id, item) {
                Ok(pk) => self.execute_for_key(table_id, &pk, send),
                Err(e) if self.is_platform() => Err(e),
                Err(_) => self.execute_primary_with_retry(table_id, send),
            },
            Point::Key(key) => self.execute_for_key(table_id, &key.encode_partition_key()?, send),
            Point::Partition(pid) => self.execute_for_partition(table_id, pid, send),
        })
    }

    /// Branch point mutations and reads enter on the base owner. A branch
    /// secondary query enters once on the inherited index owner.
    #[cfg(feature = "object")]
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

macro_rules! pooled_point {
    (table, PutItem, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@item $m, PutItem, $rt, $pt); };
    (table, GetItem, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@key $m, GetItem, $rt, $pt); };
    (table, UpdateItem, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@key $m, UpdateItem, $rt, $pt); };
    (table, DeleteItem, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@key $m, DeleteItem, $rt, $pt); };
    (table, PrepareTransact, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@act $m, PrepareTransact, $rt, $pt); };
    (table, CommitTransact, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@part $m, CommitTransact, $rt, $pt); };
    (table, AbortTransact, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@part $m, AbortTransact, $rt, $pt); };
    (stream, PollCdc, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@part $m, PollCdc, $rt, $pt); };
    (stream, ApplyGsiBatch, $m:ident, $rt:ty, $pt:ty) => { pooled_point!(@part $m, ApplyGsiBatch, $rt, $pt); };
    ($t:ident, $other:ident, $m:ident, $rt:ty, $pt:ty) => {};
    (@item $m:ident, $v:ident, $rt:ty, $pt:ty) => { fn $m(&self, r: &$rt) -> Result<$pt> { self.send_point(TableRpcRequestRef::$v(r), r.table_id, Point::Item(&r.item)) } };
    (@key $m:ident, $v:ident, $rt:ty, $pt:ty) => { fn $m(&self, r: &$rt) -> Result<$pt> { self.send_point(TableRpcRequestRef::$v(r), r.table_id, Point::Key(&r.key)) } };
    (@part $m:ident, $v:ident, $rt:ty, $pt:ty) => { fn $m(&self, r: &$rt) -> Result<$pt> { self.send_point(TableRpcRequestRef::$v(r), r.table_id, Point::Partition(r.partition_id)) } };
    (@act $m:ident, $v:ident, $rt:ty, $pt:ty) => { fn $m(&self, r: &$rt) -> Result<$pt> { self.send_point(TableRpcRequestRef::$v(r), r.action.table_id(), Point::Partition(r.partition_id)) } };
    (@ret $ty:ty) => { $ty };
    (@ret) => { () };
}

macro_rules! impl_pooled_ordinary_ports {
    ($(
        $req_tag:literal => $req_var:ident($req_ty:ty)
        $( => resp $resp_tag:literal => $resp_var:ident $(($resp_ty:ty))? )?
        | $tgt:ident, $port:ident::$method:ident($mode:ident), $kind:ident;
    )*) => {
        impl TablePort for PooledTableClient {
            $( pooled_point!(table, $req_var, $method, $req_ty, pooled_point!(@ret $($($resp_ty)?)?)); )*

            fn query(&self, req: &QueryReq) -> Result<QueryResp> {
                req.validate()?;
                self.execute_query(req)
            }

            fn batch_get_snapshot(
                &self,
                entry: &contracts::table::BatchGetTableKeys,
            ) -> Result<BatchGetResp> {
                let req = BatchGetReq { tables: vec![entry.clone()], page_bytes: None };
                req.validate()?;
                let dir = self.directory_for(entry.table_id)?;
                let first = entry.keys.first().ok_or(model::Error::NotFound)?;
                let range = dir.locate(&first.encode_partition_key()?)?;
                for key in &entry.keys[1..] {
                    if dir.locate(&key.encode_partition_key()?)?.id != range.id {
                        return Err(model::Error::resource_exhausted("snapshot spans table partitions"));
                    }
                }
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
                // Route only the first key; the owner authorizes and resolves every participant.
                self.send_routed(TableRpcRequestRef::TransactWriteBefore(req, before_ms), |send| {
                    let first = req.items.first().ok_or_else(|| {
                        model::Error::invalid_input("items", "empty transaction")
                    })?;
                    let id = first.table_id();
                    let schema = self.schema_for(id)?;
                    let key = extract_transact_action_key(first, &schema)?;
                    self.execute_for_key(id, &key.encode_partition_key()?, send)
                })
            }

            fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
                if !self.is_platform() {
                    return self.primary_client()?.table_metrics(table_id);
                }
                let before = self.refresh_directory(table_id)?;
                let [owner] = before.partitions.as_slice() else {
                    return Err(model::Error::resource_exhausted("platform inventory spans partitions"));
                };
                let metrics = self.client_for_range(owner)?.table_metrics(table_id)?;
                if metrics.table_id != table_id {
                    return Err(model::Error::corruption("platform inventory table mismatch"));
                }
                if self.refresh_directory(table_id)? != before {
                    return Err(model::Error::resource_exhausted("platform inventory placement changed"));
                }
                Ok(metrics)
            }
        }

        impl StreamConsumerPort for PooledTableClient {
            $( pooled_point!(stream, $req_var, $method, $req_ty, pooled_point!(@ret $($($resp_ty)?)?)); )*
        }
    };
}
contracts::for_each_table_op!(impl_pooled_ordinary_ports);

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
        match req.partition_id {
            Some(pid) => self.execute_for_partition(req.table_id, pid, |c| c.compact_vectors(req)),
            None => self.execute_primary_with_retry(req.table_id, |c| c.compact_vectors(req)),
        }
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

impl PartitionDirectoryPort for PooledTableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.schema_by_id(table_id).map(|s| (*s).clone())
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.schema_by_name(name).map(|s| (*s).clone())
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.refresh_directory(table_id).map(|d| (*d).clone())
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.directory_for(table_id)?.locate(pk_bytes).cloned()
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
