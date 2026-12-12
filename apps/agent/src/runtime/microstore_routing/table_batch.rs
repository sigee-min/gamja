//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
//!
//! All cross-shard transactions flow through the single canonical
//! [`transport::table_2pc::Table2pcCoordinator`] SSOT, and `CommitTransactReq`/`AbortTransactReq`
//! route deterministically in `O(1)` via `shard_for_table(req.table_id)`.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::table_runtime::TableRuntime;
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use contracts::table::*;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::table_2pc::{
    ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver, extract_transact_action_key,
};

type ShardGetGroup = (Arc<TableRuntime>, Vec<(usize, BatchGetTableKeys)>);
type ShardWriteGroup = (Arc<TableRuntime>, Vec<BatchWriteTableOps>);

pub(super) struct MicroStoreTx2pcResolver<'a>(pub(super) &'a MicroStoreTableRouter);
impl DecisionPort for MicroStoreTx2pcResolver<'_> {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        transport::table_2pc::decision::DecisionStore {
            table: self.0,
            directory: self.0,
            ensure: self.0,
        }
        .decision(request)
    }
}

impl Tx2pcResolver for MicroStoreTx2pcResolver<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut out = Vec::with_capacity(req.items.len());

        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let shard = self
                .0
                .shard_for_table(table_id)
                .map_err(Tx2pcError::Request)?;
            let eng = self
                .0
                .resolve_shard_engine(&shard)
                .map_err(Tx2pcError::Request)?;
            let schema = eng
                .get_table_schema(table_id)
                .map_err(Tx2pcError::Request)?;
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
            let port: Arc<dyn TablePort> = self.0.table_port_for_runtime(eng);
            out.push(ResolvedTxAction {
                index,
                table_id,
                partition_id: self.0.config.partition_id,
                participant_key: (shard.shard_id as u64, 0),
                port,
            });
        }
        Ok(out)
    }
}

impl MicroStoreTableRouter {
    pub(super) fn batch_get_sharded(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let mut by_shard: BTreeMap<u32, ShardGetGroup> = BTreeMap::new();
        for (idx, entry) in req.tables.iter().enumerate() {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = self.resolve_shard_engine(&shard)?;
            by_shard
                .entry(shard.shard_id)
                .or_insert_with(|| (eng, Vec::new()))
                .1
                .push((idx, entry.clone()));
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return self.table_port_for_runtime(Arc::clone(eng)).batch_get(req);
        }
        let mut ordered: Vec<Option<BatchGetTableItems>> = vec![None; req.tables.len()];
        for (_, (eng, entries)) in by_shard {
            let indices: Vec<usize> = entries.iter().map(|(i, _)| *i).collect();
            let sub_req = BatchGetReq {
                tables: entries.into_iter().map(|(_, t)| t).collect(),
            };
            let sub_resp = self.table_port_for_runtime(eng).batch_get(&sub_req)?;
            if sub_resp.tables.len() != indices.len() {
                return Err(Error::backend_message(
                    "shard batch_get response length mismatch",
                ));
            }
            for (orig_idx, item) in indices.into_iter().zip(sub_resp.tables) {
                ordered[orig_idx] = Some(item);
            }
        }
        Ok(BatchGetResp {
            tables: ordered.into_iter().flatten().collect(),
        })
    }

    pub(super) fn batch_write_sharded(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let mut by_shard: BTreeMap<u32, ShardWriteGroup> = BTreeMap::new();
        for entry in &req.tables {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = self.resolve_shard_engine(&shard)?;
            by_shard
                .entry(shard.shard_id)
                .or_insert_with(|| (eng, Vec::new()))
                .1
                .push(entry.clone());
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return self
                .table_port_for_runtime(Arc::clone(eng))
                .batch_write(req);
        }
        let mut unprocessed = Vec::new();
        for (_, (eng, tables)) in by_shard {
            let sub_resp = self
                .table_port_for_runtime(eng)
                .batch_write(&BatchWriteReq { tables })?;
            unprocessed.extend(sub_resp.unprocessed);
        }
        Ok(BatchWriteResp { unprocessed })
    }

    pub(super) fn transact_write_sharded(
        &self,
        req: &TransactWriteReq,
    ) -> Result<TransactWriteResp> {
        let resolver = MicroStoreTx2pcResolver(self);
        Table2pcCoordinator::execute_with_limit(&resolver, req, MAX_PLATFORM_ITEM_BYTES)
            .map_err(Tx2pcError::into_model_error)
    }

    pub(super) fn prepare_transact_sharded(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        self.table_port_for_table(req.action.table_id())?
            .prepare_transact_item(req)
    }

    pub(super) fn commit_transact_sharded(&self, req: &CommitTransactReq) -> Result<()> {
        req.validate()?;
        self.table_port_for_table(req.table_id)?
            .commit_transact(req)
    }

    pub(super) fn abort_transact_sharded(&self, req: &AbortTransactReq) -> Result<()> {
        req.validate()?;
        self.table_port_for_table(req.table_id)?.abort_transact(req)
    }
}
