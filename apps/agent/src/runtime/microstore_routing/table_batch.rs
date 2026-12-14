//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
//!
//! All cross-shard transactions flow through the single canonical
//! [`transport::table_2pc::Table2pcCoordinator`] SSOT, and `CommitTransactReq`/`AbortTransactReq`
//! route deterministically in `O(1)` via `shard_for_table(req.table_id)`.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::lifecycle::ReplicationCluster;
use crate::table_runtime::TableRuntime;
use contracts::replication::{AuthorityTerm, ReplicaGroupId};
use contracts::table::decision::*;
use contracts::table::*;
use model::{Error, Result};
use std::sync::OnceLock;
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

pub(crate) struct MicroStoreTx2pcResolver<'a>(pub(crate) &'a MicroStoreTableRouter);
impl DecisionPort for MicroStoreTableRouter {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        MicroStoreTx2pcResolver(self).decision(request)
    }
}

impl DecisionPort for MicroStoreTx2pcResolver<'_> {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        if !request.is_valid() {
            return Ok(DecisionReply::Rejected);
        }
        // After a restart a bound ID can address the original primary
        // without provisioning on Lookup. The receiving store still checks
        // term, identity and committed placement on each row operation.
        if let Some(bound) = request.id().and_then(|id| id.authority)
            && bound.group != self.0.config.group_id
            && (!self.0.config.enrolled || !matches!(request, DecisionRequest::Reserve(_)))
            && self.0.decision_routes.decision_table.get().is_none()
            && self.0.decision_authority()?.is_some()
        {
            return self
                .0
                .decision_routes
                .remote(bound.group)?
                .decision(request);
        }
        if self.0.config.enrolled {
            let owner = self
                .0
                .decision_owner(request)
                .map_err(|_| Error::outcome_unknown("decision placement unavailable"))?;
            if owner.group != self.0.config.group_id {
                let reply = self
                    .0
                    .decision_routes
                    .remote(owner.group)?
                    .decision(request)?;
                if let DecisionReply::Record(record) | DecisionReply::Expired(record) = &reply
                    && !record
                        .reservation
                        .id
                        .authority
                        .is_some_and(|bound| bound.group == owner.group && bound.term <= owner.term)
                {
                    return Err(Error::outcome_unknown("unexpected decision authority"));
                }
                return Ok(reply);
            }
            if self.0.decision_authority()? != Some(owner) {
                return Err(Error::outcome_unknown("stale decision primary"));
            }
        }
        transport::table_2pc::decision::DecisionStore {
            clock: self.0.decision_clock.as_ref(),
            table: self.0,
            directory: self.0,
            ensure: self.0,
        }
        .decision(request)
    }
}

pub(super) fn unique_action_key(
    action: &TransactWriteAction,
    schema: &TableSchema,
    seen_keys: &mut BTreeSet<(TableId, Vec<u8>)>,
) -> std::result::Result<TableKey, Tx2pcError> {
    let key = extract_transact_action_key(action, schema)
        .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
    let composite = key
        .encode_composite_key()
        .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
    if !seen_keys.insert((action.table_id(), composite)) {
        return Err(Tx2pcError::Validation(
            "Transaction request cannot include multiple operations on one item".into(),
        ));
    }
    Ok(key)
}

impl Tx2pcResolver for MicroStoreTx2pcResolver<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut checked = BTreeMap::new();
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
            let key = unique_action_key(action, &schema, &mut seen_keys)?;
            // Preflight every key before the first prepare. Persist the same
            // checked partition for redelivery from a remote decision primary.
            let mut partition_id = self.0.config.partition_id;
            if self.0.config.enrolled && schema.is_platform_managed() {
                let part = match checked.entry(table_id) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => entry.insert(
                        self.0
                            .confirm_owner(&schema, None, true)
                            .map_err(Tx2pcError::Request)?,
                    ),
                };
                if !part.contains(&key.encode_partition_key().map_err(Tx2pcError::Request)?) {
                    return Err(Tx2pcError::Request(partition_out_of_split_range(
                        table_id, part.epoch,
                    )));
                }
                partition_id = part.id;
            }
            let port: Arc<dyn TablePort> = self.0.table_port_for_runtime(eng);
            out.push(ResolvedTxAction {
                group: self.0.config.enrolled.then_some(self.0.config.group_id),
                index,
                table_id,
                partition_id,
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

#[cfg(test)]
type AfterPrepare = dyn Fn(&Reservation) -> bool + Send + Sync;

#[derive(Default)]
pub(super) struct DecisionRoutes {
    #[cfg(test)]
    pub(super) after_prepare: OnceLock<Box<AfterPrepare>>,
    leader_term: OnceLock<Box<dyn Fn() -> Result<AuthorityTerm> + Send + Sync>>,
    decision_table: OnceLock<TableId>,
    peer: OnceLock<Box<DecisionPeer>>,
}

impl DecisionRoutes {
    pub(super) fn local(&self, group: ReplicaGroupId) -> Result<Option<DecisionAuthority>> {
        self.leader_term
            .get()
            .map(|term| {
                Ok(DecisionAuthority {
                    group,
                    term: term()?,
                })
            })
            .transpose()
    }

    pub(super) fn has_peers(&self) -> bool {
        self.peer.get().is_some()
    }

    pub(super) fn remote(&self, group: ReplicaGroupId) -> Result<TableClient> {
        self.peer
            .get()
            .ok_or_else(|| Error::outcome_unknown("missing 2PC peer directory"))?(group)
    }
}

impl MicroStoreTableRouter {
    // Only the immutable ID can be reused. Resolve the bucket against a
    // fresh, validated cover for every phase, including unbound replay.
    fn decision_owner(&self, request: &DecisionRequest) -> Result<DecisionAuthority> {
        let spec = platform_specs::tx_decisions_spec();
        let cache = &self.decision_routes.decision_table;
        let table = if let Some(id) = cache.get() {
            *id
        } else {
            let id = match self.get_table_schema_by_name(&TableName::parse(&spec.name)?) {
                Ok(schema) => schema.id,
                Err(Error::NotFound) if matches!(request, DecisionRequest::Reserve(_)) => {
                    self.table_ids.provision_platform_table(&spec, self)?
                }
                Err(err) => return Err(err),
            };
            *cache.get_or_init(|| id)
        };
        let schema = spec.to_table_schema(table, 1)?;
        let view = self.config.platform_directory(&schema)?;
        let bucket = match request {
            DecisionRequest::Unresolved { cursor, .. } => cursor.bucket,
            _ => request.id().ok_or(Error::NotFound)?.bucket(),
        };
        let key = KeyScalar::Binary(vec![bucket]).encode_order_key()?;
        let part = view.directory.locate(&key)?;
        let group = view
            .groups
            .iter()
            .find(|g| g.group_id == part.group_id)
            .ok_or(Error::NotFound)?;
        if request
            .id()
            .and_then(|id| id.authority)
            .is_some_and(|bound| bound.group != group.group_id || bound.term > group.term)
        {
            return Err(Error::outcome_unknown("wrong decision group or stale term"));
        }
        Ok(DecisionAuthority {
            group: group.group_id,
            term: group.term,
        })
    }

    pub(crate) fn attach_decision_cluster(&self, cluster: &Arc<ReplicationCluster>) -> Result<()> {
        let cluster = Arc::downgrade(cluster);
        self.attach_leader_term(move || {
            cluster
                .upgrade()
                .ok_or_else(|| Error::outcome_unknown("replication stopped"))?
                .primary_term()
        })
    }

    pub(super) fn attach_leader_term(
        &self,
        term: impl Fn() -> Result<AuthorityTerm> + Send + Sync + 'static,
    ) -> Result<()> {
        self.decision_routes
            .leader_term
            .set(Box::new(term))
            .map_err(|_| Error::invalid_input("cluster", "duplicate decision cluster"))
    }

    fn owns_participant_group(&self, group: ReplicaGroupId) -> bool {
        if self.config.enrolled && self.decision_routes.leader_term.get().is_none() {
            return false;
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
        if target.is_some() != local.is_some() {
            return Err(Error::outcome_unknown(
                "missing or unexpected 2PC authority",
            ));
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

    /// One replicated scheduling hint per group, outside the decision table.
    /// A single byte starts a bucket. Within a bucket the last logical ID
    /// supplies both the bucket and the exclusive seek, even after settlement.
    pub(super) fn recover_decision_tick(&self) -> Result<usize> {
        use contracts::storage::{KvBatchOp, encode_tkv1_ops};
        let shard = self.router.primary_shard();
        shard.runtime().require_writable()?;
        let key = ::table::keys::global_meta_key(b"2pc_recovery")?;
        let saved = shard.snapshot()?.get(&key)?;
        let start = match saved.as_deref() {
            None => DecisionCursor::default(),
            Some(&[bucket]) => DecisionCursor {
                bucket,
                after: None,
            },
            Some(bytes) if bytes.len() == DecisionId::ENCODED_LEN => {
                let id = DecisionId::decode_from(&mut model::binary::ByteCursor::new(bytes))?;
                DecisionCursor {
                    bucket: id.bucket(),
                    after: Some(id),
                }
            }
            Some(_) => return Err(Error::corruption("invalid decision recovery cursor")),
        };
        let mut cursor = start;
        // At most eight probes, stopping at the first nonempty page. An empty
        // pass takes 32 successful ticks (160 seconds at the default cadence).
        let result = self.recover_pages(&mut cursor, 8);
        if cursor != start {
            let guard = match saved.as_deref() {
                Some(old) => KvBatchOp::AssertEq(&key, old),
                None => KvBatchOp::AssertAbsent(&key),
            };
            let mut bytes = Vec::new();
            let edit = if cursor == DecisionCursor::default() {
                KvBatchOp::Delete(&key)
            } else {
                match cursor.after {
                    Some(id) => id.encode_into(&mut bytes),
                    None => bytes.push(cursor.bucket),
                }
                KvBatchOp::Put(&key, &bytes)
            };
            // A competing worker may already have advanced the hint. A lost
            // reply replays only idempotent decision and participant operations.
            let batch = encode_tkv1_ops([guard, edit], 256)?;
            shard
                .runtime()
                .commit_table_kv_batch_conditional(0, batch.into())?;
        }
        result
    }

    pub fn recover_decisions(&self, cursor: &mut DecisionCursor) -> Result<usize> {
        self.recover_pages(cursor, 1)
    }

    fn recover_pages(&self, cursor: &mut DecisionCursor, probes: usize) -> Result<usize> {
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
        for _ in 0..probes {
            let request = DecisionRequest::Unresolved {
                cursor: *cursor,
                limit: MAX_DECISION_PAGE,
            };
            // Revisit an unavailable bucket next pass without starving the rest.
            *cursor = DecisionCursor {
                bucket: cursor.bucket.wrapping_add(1),
                after: None,
            };
            let DecisionReply::Page { records, next } = authority.decision(&request)? else {
                return Err(Error::outcome_unknown("missing decision page"));
            };
            *cursor = next.unwrap_or_default();
            if !records.is_empty() {
                return self.recover_records(records);
            }
            if next.is_none() {
                break;
            }
        }
        Ok(0)
    }

    fn recover_records(&self, records: Vec<DecisionRecord>) -> Result<usize> {
        let authority = MicroStoreTx2pcResolver(self);
        let mut count = 0;
        let mut failure = None;
        for mut r in records {
            if r.decision.is_none() && self.decision_clock.now_ms() >= r.deadline_ms {
                // Publish the abort before delivering anything. A concurrent
                // commit or generation change defeats this exact reservation CAS.
                let reply = authority.decision(&DecisionRequest::Decide {
                    reservation: r.reservation.clone(),
                    revision: r.revision,
                    outcome: Outcome::Abort,
                    votes: Vec::new(),
                });
                let winner = match reply {
                    Ok(DecisionReply::Record(winner)) => winner,
                    Ok(_) => continue,
                    Err(error) => {
                        failure.get_or_insert(error);
                        continue;
                    }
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
                        // A guarded remote delivery needs an affirmative
                        // table classification. Never guess on controller loss.
                        remote = if r.reservation.commit_before_ms.is_some() && self.config.enrolled
                        {
                            let Ok(port) = self.guarded_delivery(client, p, group) else {
                                continue;
                            };
                            port
                        } else {
                            client
                        };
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
                    match r.acknowledge(&authority, *p) {
                        Ok(_) => count += 1,
                        Err(error) => {
                            failure.get_or_insert(error);
                        }
                    }
                }
            }
        }
        failure.map_or(Ok(count), Err)
    }
}
