//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
//!
//! All cross-shard transactions flow through the single canonical
//! [`transport::table_2pc::Table2pcCoordinator`] SSOT, and `CommitTransactReq`/`AbortTransactReq`
//! route deterministically in `O(1)` via `shard_for_table(req.table_id)`.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::lifecycle::ReplicationCluster;
use crate::table_runtime::TableRuntime;
use contracts::replication::ReplicaGroupId;
use contracts::table::decision::*;
use contracts::table::*;
use model::{Error, Result};
use std::sync::{OnceLock, Weak};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::TableClient;
use transport::table_2pc::{
    ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver, extract_transact_action_key,
};

#[derive(Default)]
struct ShardReads {
    by_table: BTreeMap<TableId, u32>,
    ports: BTreeMap<u32, Arc<dyn TablePort>>,
}

impl batch_read::BatchRoute for ShardReads {
    type Target = u32;
    type Failure = Error;
    fn error(error: Error) -> Error {
        error
    }
    fn target(&self, table: TableId, _: &TableKey) -> Result<u32> {
        self.by_table.get(&table).copied().ok_or(Error::NotFound)
    }
    fn port(&self, id: u32) -> Result<Arc<dyn TablePort>> {
        self.ports.get(&id).cloned().ok_or(Error::NotFound)
    }
    fn refresh(&self, _: TableId) -> Result<()> {
        // The upstream directory owner must re-route partition moves.
        Err(Error::Conflict(PARTITION_OUT_OF_SPLIT_RANGE.into()))
    }
}

type ShardWriteGroup = (Arc<TableRuntime>, Vec<BatchWriteTableOps>);

pub(super) struct MicroStoreTx2pcResolver<'a>(pub(super) &'a MicroStoreTableRouter);
impl DecisionPort for MicroStoreTx2pcResolver<'_> {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        transport::table_2pc::decision::DecisionStore {
            clock: self.0.decision_clock.as_ref(),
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
                group: None,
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
        let mut routes = ShardReads::default();
        for entry in &req.tables {
            if routes.by_table.contains_key(&entry.table_id) {
                continue;
            }
            let shard = self.shard_for_table(entry.table_id)?;
            routes.by_table.insert(entry.table_id, shard.shard_id);
            if let std::collections::btree_map::Entry::Vacant(port) =
                routes.ports.entry(shard.shard_id)
            {
                port.insert(self.table_port_for_runtime(self.resolve_shard_engine(&shard)?));
            }
        }
        if routes.ports.len() == 1
            && let Some(port) = routes.ports.values().next()
        {
            return port.batch_get(req);
        }
        let mut max_item_bytes = MAX_ITEM_BYTES;
        for table in routes.by_table.keys() {
            max_item_bytes = max_item_bytes.max(self.get_table_schema(*table)?.max_item_bytes());
        }
        batch_read::collect(req, max_item_bytes, &routes).map(|(reply, _)| reply)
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

type DecisionPeer = dyn Fn(ReplicaGroupId) -> Result<TableClient> + Send + Sync;

#[derive(Default)]
pub(super) struct DecisionRoutes {
    replication: OnceLock<Weak<ReplicationCluster>>,
    peer: OnceLock<Box<DecisionPeer>>,
    standalone_owner: OnceLock<Box<dyn Fn(ReplicaGroupId) -> bool + Send + Sync>>,
}

impl DecisionRoutes {
    pub(super) fn local(&self, group: ReplicaGroupId) -> Result<Option<DecisionAuthority>> {
        self.replication
            .get()
            .map(|weak| {
                let cluster = weak
                    .upgrade()
                    .ok_or_else(|| Error::outcome_unknown("replication stopped"))?;
                Ok(DecisionAuthority {
                    group,
                    term: cluster.primary_term()?,
                })
            })
            .transpose()
    }

    fn remote(&self, group: ReplicaGroupId) -> Result<TableClient> {
        self.peer
            .get()
            .ok_or_else(|| Error::outcome_unknown("missing 2PC peer directory"))?(group)
    }
}

impl MicroStoreTableRouter {
    pub(crate) fn attach_decision_cluster(&self, cluster: &Arc<ReplicationCluster>) -> Result<()> {
        self.decision_routes
            .replication
            .set(Arc::downgrade(cluster))
            .map_err(|_| Error::invalid_input("cluster", "duplicate decision cluster"))
    }

    pub(crate) fn attach_standalone_owner(
        &self,
        owns: impl Fn(ReplicaGroupId) -> bool + Send + Sync + 'static,
    ) -> Result<()> {
        self.decision_routes
            .standalone_owner
            .set(Box::new(owns))
            .map_err(|_| Error::invalid_input("cluster", "duplicate standalone group resolver"))
    }

    fn owns_participant_group(&self, group: ReplicaGroupId) -> bool {
        // An enrolled standalone agent has no configured replica group. Its
        // runtime default is not evidence of ownership of a controller route.
        if self.config.enrolled && self.decision_routes.replication.get().is_none() {
            return self
                .decision_routes
                .standalone_owner
                .get()
                .is_some_and(|owns| owns(group));
        }
        self.config.group_id == group
    }

    /// Resolve the current leader on every contact, including post-restart redelivery.
    pub fn attach_decision_peers(
        &self,
        peer: impl Fn(ReplicaGroupId) -> Result<TableClient> + Send + Sync + 'static,
    ) -> Result<()> {
        self.decision_routes
            .peer
            .set(Box::new(peer))
            .map_err(|_| Error::invalid_input("peer", "duplicate decision directory"))
    }
}

// Engines live in the router cache. Keep only a weak edge back to that cache
// so dropping the last router releases the stores and their worker handles.
struct ParticipantAuthority {
    template: MicroStoreTableRouter,
    engines: std::sync::Weak<parking_lot::Mutex<std::collections::HashMap<u32, Arc<TableRuntime>>>>,
}

impl DecisionPort for ParticipantAuthority {
    fn owns_participant_group(&self, group: ReplicaGroupId) -> bool {
        self.template.owns_participant_group(group)
    }
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        let target = request.id().and_then(|id| id.authority);
        let local = self.template.decision_authority()?;
        match (target, local) {
            (Some(bound), Some(here)) if bound.group != here.group => {
                return self
                    .template
                    .decision_routes
                    .remote(bound.group)?
                    .decision(request);
            }
            (Some(_), Some(_)) | (None, None) => (),
            _ => {
                return Err(Error::outcome_unknown(
                    "missing or unexpected 2PC authority",
                ));
            }
        }
        let mut router = self.template.clone();
        router.engines = self
            .engines
            .upgrade()
            .ok_or_else(|| Error::outcome_unknown("table router stopped"))?;
        MicroStoreTx2pcResolver(&router).decision(request)
    }
}

impl MicroStoreTableRouter {
    pub(super) fn participant_authority(&self) -> Arc<dyn DecisionPort> {
        let mut template = self.with_fences(&[]);
        let engines = Arc::downgrade(&template.engines);
        template.engines = Arc::default();
        Arc::new(ParticipantAuthority { template, engines })
    }

    /// Continue even across empty buckets and revisit failed deliveries on the
    /// next pass. A reservation can expire before any participant prepares.
    pub fn recover_decisions(&self, cursor: &mut DecisionCursor) -> Result<usize> {
        let name = TableName::parse(platform_specs::TX_DECISIONS_TABLE)?;
        match self.get_table_schema_by_name(&name) {
            Err(Error::NotFound) => return Ok(0),
            // Let the decision authority resume an interrupted index migration.
            Err(e) if TableConflict::of(&e) == Some(TableConflict::ItemLocked) => (),
            other => {
                other?;
            }
        }
        let authority = MicroStoreTx2pcResolver(self);
        let DecisionReply::Page { records, next } =
            authority.decision(&DecisionRequest::Unresolved {
                cursor: *cursor,
                limit: MAX_DECISION_PAGE,
            })?
        else {
            return Err(Error::outcome_unknown("missing decision page"));
        };
        *cursor = next.unwrap_or_default();
        let mut count = 0;
        for mut r in records {
            if r.decision.is_none() && self.decision_clock.now_ms() >= r.deadline_ms {
                // Publish the abort before delivering anything. A concurrent
                // commit or generation change defeats this exact reservation CAS.
                let reply = authority.decision(&DecisionRequest::Decide {
                    reservation: r.reservation.clone(),
                    revision: r.revision,
                    outcome: Outcome::Abort,
                    votes: Vec::new(),
                })?;
                let DecisionReply::Record(winner) = reply else {
                    continue;
                };
                if winner.reservation != r.reservation {
                    continue;
                }
                r = winner;
            }
            let Some(outcome) = r.decision else { continue };
            for (index, p) in r.reservation.participants.iter().enumerate() {
                if r.acknowledged.binary_search(p).is_ok() {
                    continue;
                }
                let decision_id = r.reservation.id;
                let remote;
                let port: &dyn TablePort = match r.reservation.groups.get(index) {
                    Some(&group) if !self.owns_participant_group(group) => {
                        let Ok(client) = self.decision_routes.remote(group) else {
                            continue;
                        };
                        remote = client;
                        &remote
                    }
                    _ => self,
                };
                let result = match outcome {
                    Outcome::Commit => port.commit_transact(&CommitTransactReq {
                        decision_id,
                        table_id: p.table,
                        tx_id: p.action,
                        partition_id: p.partition,
                    }),
                    Outcome::Abort => port.abort_transact(&AbortTransactReq {
                        decision_id,
                        table_id: p.table,
                        tx_id: p.action,
                        partition_id: p.partition,
                    }),
                };
                if result.is_ok() {
                    r.acknowledge(&authority, *p)?;
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}
