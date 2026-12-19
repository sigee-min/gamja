//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
//!
//! All cross-shard transactions flow through the single canonical
//! [`transport::table_2pc::Table2pcCoordinator`] SSOT, and `CommitTransactReq`/`AbortTransactReq`
//! route deterministically in `O(1)` via `shard_for_table(req.table_id)`.
#![forbid(unsafe_code)]

mod branch;
mod placement;

use self::placement::authority_within;
use super::table::MicroStoreTableRouter;
use crate::{lifecycle::ReplicationCluster, table_runtime::TableRuntime};
use contracts::replication::{AuthorityTerm, ReplicaGroupId};
use contracts::storage::{KvBatchOp, encode_tkv1_ops};
use contracts::table::{decision::*, *};
use model::{Error, Result, binary::ByteCursor};
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map::Entry};
use std::sync::{Arc, OnceLock, Weak};
use transport::TableClient;
use transport::table_2pc::{
    ResolvedTxAction, Tx2pcError, Tx2pcResolver, decision::DecisionStore,
    extract_transact_action_key,
};

type TxActionTarget = (
    PartitionId,
    Option<ReplicaGroupId>,
    (u64, u64),
    Arc<dyn TablePort>,
);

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

pub(super) fn resolve_tx_actions(
    req: &TransactWriteReq,
    mut resolve: impl FnMut(
        usize,
        TableId,
        &mut dyn FnMut(&TableSchema) -> std::result::Result<TableKey, Tx2pcError>,
    ) -> std::result::Result<TxActionTarget, Tx2pcError>,
) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
    let mut seen_keys = BTreeSet::new();
    let mut out = Vec::with_capacity(req.items.len());
    for (index, action) in req.items.iter().enumerate() {
        let table_id = action.table_id();
        let mut extract_key = |schema: &TableSchema| {
            let key = extract_transact_action_key(action, schema)
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let composite = key
                .encode_composite_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            if !seen_keys.insert((table_id, composite)) {
                return Err(Tx2pcError::Validation(
                    "Transaction request cannot include multiple operations on one item".into(),
                ));
            }
            Ok(key)
        };
        let (partition_id, group, participant_key, port) =
            resolve(index, table_id, &mut extract_key)?;
        out.push(ResolvedTxAction {
            group,
            index,
            table_id,
            partition_id,
            participant_key,
            port,
        });
    }
    Ok(out)
}

impl Tx2pcResolver for MicroStoreTableRouter {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut checked = BTreeMap::new();
        resolve_tx_actions(req, |_index, table_id, extract_key| {
            let shard = self
                .shard_for_table(table_id)
                .map_err(Tx2pcError::Request)?;
            let eng = self
                .resolve_shard_engine(&shard)
                .map_err(Tx2pcError::Request)?;
            let schema = eng
                .get_table_schema(table_id)
                .map_err(Tx2pcError::Request)?;
            let key = extract_key(&schema)?;
            // Preflight every key before the first prepare. Persist the same
            // checked partition for redelivery from a remote decision primary.
            let mut partition_id = self.config.partition_id;
            if self.config.enrolled && schema.is_platform_managed() {
                let part = match checked.entry(table_id) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => entry.insert(
                        self.confirm_owner(&schema, None, true)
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
            Ok((
                partition_id,
                self.config.enrolled.then_some(self.config.group_id),
                (shard.shard_id as u64, 0),
                self.apply_fences(eng),
            ))
        })
    }
}

impl MicroStoreTableRouter {
    pub(super) fn batch_get_sharded(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let mut routes = ShardReads::default();
        for entry in &req.tables {
            if let Entry::Vacant(slot) = routes.by_table.entry(entry.table_id) {
                let shard = self.shard_for_table(entry.table_id)?;
                slot.insert(shard.shard_id);
                if let Entry::Vacant(port) = routes.ports.entry(shard.shard_id) {
                    port.insert(self.apply_fences(self.resolve_shard_engine(&shard)?));
                }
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
        let mut by_shard: BTreeMap<u32, (Arc<TableRuntime>, Vec<BatchWriteTableOps>)> =
            BTreeMap::new();
        for entry in &req.tables {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = match by_shard.entry(shard.shard_id) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert((
                    self.apply_fences(self.resolve_shard_engine(&shard)?),
                    Vec::new(),
                )),
            };
            eng.1.push(entry.clone());
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return eng.batch_write(req);
        }
        let mut unprocessed = Vec::new();
        for (_, (eng, tables)) in by_shard {
            unprocessed.extend(eng.batch_write(&BatchWriteReq { tables })?.unprocessed);
        }
        Ok(BatchWriteResp { unprocessed })
    }

    // Only the immutable ID can be reused. Resolve the bucket against a
    // fresh, validated cover for every phase, including unbound replay.
    fn decision_owner(&self, request: &DecisionRequest) -> Result<DecisionAuthority> {
        let spec = platform_specs::tx_decisions_spec();
        let cache = &self.decision_routes.decision_table;
        let table = match cache.get() {
            Some(&id) => id,
            None => {
                let id = match self.get_table_schema_by_name(&TableName::parse(&spec.name)?) {
                    Ok(schema) => schema.id,
                    Err(Error::NotFound) if request.provisions_table() => {
                        self.table_ids.provision_platform_table(&spec, self)?
                    }
                    Err(err) => return Err(err),
                };
                *cache.get_or_init(|| id)
            }
        };
        let schema = spec.to_table_schema(table, 1)?;
        let view = self.config.platform_directory(&schema)?;
        let bucket = match request {
            DecisionRequest::Unresolved { cursor, .. } => cursor.bucket,
            DecisionRequest::Branch { request, .. } => request.bucket(),
            _ => request.id().ok_or(Error::NotFound)?.bucket(),
        };
        let key = KeyScalar::Binary(vec![bucket]).encode_order_key()?;
        let part = view.directory.locate(&key)?;
        let group = view
            .groups
            .iter()
            .find(|g| g.group_id == part.group_id)
            .ok_or(Error::NotFound)?;
        let owner = DecisionAuthority {
            group: group.group_id,
            term: group.term,
        };
        if request
            .id()
            .and_then(|id| id.authority)
            .is_some_and(|bound| !authority_within(bound, owner))
        {
            return Err(Error::outcome_unknown("wrong decision group or stale term"));
        }
        Ok(owner)
    }

    pub(crate) fn attach_decision_cluster(&self, cluster: &Arc<ReplicationCluster>) -> Result<()> {
        let cluster = Arc::downgrade(cluster);
        self.decision_routes
            .leader_term
            .set(Box::new(move || {
                cluster
                    .upgrade()
                    .ok_or_else(|| Error::outcome_unknown("replication stopped"))?
                    .primary_term()
            }))
            .map_err(|_| Error::invalid_input("cluster", "duplicate decision cluster"))
    }

    fn owns_participant_group(&self, group: ReplicaGroupId) -> bool {
        !(self.config.enrolled && self.decision_routes.leader_term.get().is_none())
            && self.config.group_id == group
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
                let id = DecisionId::decode_from(&mut ByteCursor::new(bytes))?;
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
        match self.get_table_schema_by_name(&TableName::parse(platform_specs::TX_DECISIONS_TABLE)?)
        {
            Err(Error::NotFound) => return Ok(0),
            other => _ = other?,
        }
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
            let DecisionReply::Page { records, next } = self.decision(&request)? else {
                return Err(Error::outcome_unknown("missing decision page"));
            };
            *cursor = next.unwrap_or_default();
            if records.is_empty() {
                if next.is_none() {
                    break;
                }
                continue;
            }
            let mut count = 0;
            let mut failure = None;
            for mut r in records {
                if r.decision.is_none() && self.decision_clock.now_ms() >= r.deadline_ms {
                    // Publish the abort before delivering anything. A concurrent
                    // commit or generation change defeats this exact reservation CAS.
                    let decide = DecisionRequest::Decide {
                        reservation: r.reservation.clone(),
                        revision: r.revision,
                        outcome: Outcome::Abort,
                        votes: Vec::new(),
                    };
                    r = match self.decision(&decide) {
                        Ok(DecisionReply::Record(w)) if w.reservation == r.reservation => w,
                        Ok(_) => continue,
                        Err(error) => {
                            failure.get_or_insert(error);
                            continue;
                        }
                    };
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
                            remote = if r.reservation.commit_before_ms.is_some()
                                && self.config.enrolled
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
                        match r.acknowledge(self, *p) {
                            Ok(_) => count += 1,
                            Err(error) => _ = failure.get_or_insert(error),
                        }
                    }
                }
            }
            return failure.map_or(Ok(count), Err);
        }
        Ok(0)
    }
}

type DecisionPeer = dyn Fn(ReplicaGroupId) -> Result<TableClient> + Send + Sync;

#[derive(Default)]
pub(super) struct DecisionRoutes {
    leader_term: OnceLock<Box<dyn Fn() -> Result<AuthorityTerm> + Send + Sync>>,
    decision_table: OnceLock<TableId>,
    peer: OnceLock<Box<DecisionPeer>>,
}

impl DecisionRoutes {
    pub(super) fn local(&self, group: ReplicaGroupId) -> Result<Option<DecisionAuthority>> {
        self.leader_term
            .get()
            .map(|t| t().map(|term| DecisionAuthority { group, term }))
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

impl DecisionPort for MicroStoreTableRouter {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        if !request.is_valid() {
            return Ok(DecisionReply::Rejected);
        }
        if let DecisionRequest::Branch {
            authority: Some(bound),
            request,
        } = request
            && let BranchDecision::Probe {
                hold,
                epoch,
                revision,
            } = request.as_ref()
        {
            return self.probe_mounts(*bound, hold, *epoch, *revision);
        }
        // After a restart a bound ID can address the original primary
        // without provisioning on Lookup. The receiving store still checks
        // term, identity and committed placement on each row operation.
        if let Some(bound) = request.id().and_then(|id| id.authority)
            && bound.group != self.config.group_id
            && (!self.config.enrolled || !matches!(request, DecisionRequest::Reserve(_)))
            && self.decision_routes.decision_table.get().is_none()
            && self.decision_authority()?.is_some()
        {
            return self.decision_routes.remote(bound.group)?.decision(request);
        }
        let owner = self
            .config
            .enrolled
            .then(|| {
                self.decision_owner(request)
                    .map_err(|_| Error::outcome_unknown("decision placement unavailable"))
            })
            .transpose()?;
        // Bind only at the originating Agent. A receiving Agent must serve
        // locally under the same directory view and current leader term.
        let routed;
        let request = match request {
            DecisionRequest::Branch {
                authority: Some(bound),
                ..
            } => {
                if owner != Some(*bound) || bound.group != self.config.group_id {
                    return Err(Error::outcome_unknown("stale branch decision placement"));
                }
                request
            }
            DecisionRequest::Branch {
                authority: None,
                request: op,
            } => {
                routed = DecisionRequest::Branch {
                    authority: owner.map_or_else(|| self.decision_authority(), |h| Ok(Some(h)))?,
                    request: op.clone(),
                };
                &routed
            }
            _ => request,
        };
        if let Some(owner) = owner {
            if owner.group != self.config.group_id {
                let reply = self
                    .decision_routes
                    .remote(owner.group)?
                    .decision(request)?;
                if let DecisionReply::Record(record) | DecisionReply::Expired(record) = &reply
                    && !record
                        .reservation
                        .id
                        .authority
                        .is_some_and(|bound| authority_within(bound, owner))
                {
                    return Err(Error::outcome_unknown("unexpected decision authority"));
                }
                return Ok(reply);
            }
            if self.decision_authority()? != Some(owner) {
                return Err(Error::outcome_unknown("stale decision primary"));
            }
        }
        DecisionStore {
            clock: self.decision_clock.as_ref(),
            table: self,
            directory: self,
            ensure: self,
        }
        .decision(request)
    }
}

// Engines live in the router cache. Keep only a weak edge back to that cache
// so dropping the last router releases the stores and their worker handles.
struct ParticipantAuthority {
    template: MicroStoreTableRouter,
    engines: Weak<parking_lot::Mutex<HashMap<u32, Arc<TableRuntime>>>>,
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
        router.decision(request)
    }
}
