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
        if matches!(request, DecisionRequest::Branch { .. })
            && !self.0.router.branch_frame_format().qualified_owners()
        {
            return Err(Error::FeatureNotActive);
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
            return self.0.probe_mounts(*bound, hold, *epoch, *revision);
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
        let owner = if self.0.config.enrolled {
            Some(
                self.0
                    .decision_owner(request)
                    .map_err(|_| Error::outcome_unknown("decision placement unavailable"))?,
            )
        } else {
            None
        };
        // Bind only at the originating Agent. A receiving Agent must serve
        // locally under the same directory view and current leader term.
        let routed;
        let request = match request {
            DecisionRequest::Branch {
                authority: Some(bound),
                ..
            } => {
                if owner != Some(*bound) || bound.group != self.0.config.group_id {
                    return Err(Error::outcome_unknown("stale branch decision placement"));
                }
                request
            }
            DecisionRequest::Branch {
                authority: None,
                request: op,
            } => {
                routed = DecisionRequest::Branch {
                    authority: match owner {
                        Some(home) => Some(home),
                        None => self.0.decision_authority()?,
                    },
                    request: op.clone(),
                };
                &routed
            }
            _ => request,
        };
        if let Some(owner) = owner {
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
    /// A direct deployment has one logical group. With replication the
    /// serving primary supplies its term even without a Controller directory.
    fn direct_branch_placement(&self, shard: u32) -> Result<BranchPlacement> {
        if self.config.enrolled
            || self.config.platform_authority.is_some()
            || self.decision_routes.has_peers()
            || !self.router.branch_frame_format().qualified_owners()
        {
            return Err(Error::FeatureNotActive);
        }
        Ok(BranchPlacement {
            participant: self.decision_authority()?.unwrap_or(DecisionAuthority {
                group: self.config.group_id,
                term: AuthorityTerm(1),
            }),
            shard,
            epoch: 1,
            revision: 1,
        })
    }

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
                Err(Error::NotFound) if request.provisions_table() => {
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

impl MicroStoreTableRouter {
    fn install_digest(identity: [u8; 16], revision: u64, lineage: &[u8], bytes: &[u8]) -> [u8; 16] {
        let mut hash = blake3::Hasher::new_derive_key("gamja branch install v1");
        hash.update(&identity);
        hash.update(&revision.to_be_bytes());
        hash.update(&(lineage.len() as u64).to_be_bytes());
        hash.update(lineage);
        hash.update(bytes);
        let mut operation = [0; 16];
        operation.copy_from_slice(&hash.finalize().as_bytes()[..16]);
        operation
    }

    pub(crate) fn reserve_bound_install(
        &self,
        req: &contracts::branch::CreateBranchReq,
        store_id: [u8; 16],
        lineage: &[u8],
        fork: Option<&TableForkBinding>,
        existing: Option<&contracts::branch::BranchRef>,
    ) -> Result<Option<BranchReservation>> {
        use BranchPhase::*;
        req.validate()?;
        let owner = self
            .router
            .shards()
            .iter()
            .find(|s| s.store_id() == store_id)
            .cloned()
            .ok_or_else(|| Error::conflict("unmounted branch store"))?;
        if !self.router.branch_frame_format().qualified_owners() {
            return Ok(None);
        }
        let cover = self
            .config
            .enrolled
            .then(|| self.branch_cover())
            .transpose()?;
        let placement = match &cover {
            Some(map) => map.placement(
                self.decision_authority()?.ok_or(Error::FeatureNotActive)?,
                owner.shard_id,
            ),
            None => self.direct_branch_placement(owner.shard_id)?,
        };
        let store = owner.branch_store();
        // Reject an incomplete mount before even attempting table bootstrap.
        for shard in self.router.shards().iter() {
            shard.check_healthy()?;
        }
        let port = self;
        let identity = if fork.is_some() {
            placement.participant.group.0
        } else {
            store_id
        };
        let bytes = match existing {
            Some(frame) => serde_json::to_vec(frame),
            None => serde_json::to_vec(req),
        }
        .map_err(|_| Error::corruption("branch request"))?;
        let inspect = |revision: u64| {
            let operation = Self::install_digest(identity, revision, lineage, &bytes);
            BranchReservation {
                branch: req.branch_id.as_str().to_owned(),
                revision,
                incarnation: revision,
                operation,
                placement,
                phase: Inspect,
                retirement: None,
                fork: fork.cloned().map(Box::new),
            }
        };
        // Bootstrap with insert-if-absent. Reading an unprovisioned decision
        // table is not proof of absence.
        let hold = match inspect(1).publish(port, None) {
            Ok(row) => row,
            Err(Error::Conflict(_)) => {
                let row = port
                    .branch_decision(BranchDecision::Read(req.branch_id.as_str().into()))?
                    .ok_or_else(|| Error::outcome_unknown("lost branch reservation"))?;
                // A crash can separate physical removal from publication. The
                // deletion stamp must still be on its original healthy mount,
                // and every mount must be free of frames and SQL intents.
                let row = if row.phase == Deleting && (row.fork.is_none() || cover.is_some()) {
                    let original = self
                        .router
                        .shard_by_id(row.placement.shard)
                        .ok_or_else(|| Error::conflict("original branch shard unavailable"))?;
                    let physical = original.branch_store();
                    if row.placement.participant.group != placement.participant.group
                        || row.placement.participant.term > placement.participant.term
                        || physical
                            .store()
                            .snapshot()?
                            .get_with(
                                &BranchReservation::stamp_key(&req.branch_id),
                                BranchReservation::decode,
                            )?
                            .as_ref()
                            != Some(&row)
                    {
                        return Err(Error::conflict("unresolved branch removal"));
                    }
                    crate::runtime::rdb::branch_inventory(
                        &self.router,
                        physical.store(),
                        &req.branch_id,
                    )?;
                    if let Some(map) = &cover
                        && !self.discover_branch(&row, map)?.is_empty()
                    {
                        return Err(Error::conflict("branch release incomplete"));
                    }
                    row.successor(Vacant)?.publish(port, Some(&row))?
                } else {
                    row
                };
                match row.phase {
                    Vacant => BranchReservation {
                        retirement: row.retirement,
                        ..inspect(row.successor(Inspect)?.revision)
                    }
                    .publish(port, Some(&row))?,
                    Inspect | Creating
                        if row.operation == inspect(row.incarnation).operation
                            && row.placement.participant.group == placement.participant.group
                            && row.placement.participant.term <= placement.participant.term
                            && row.placement.shard == placement.shard
                            && row.fork.is_some() == fork.is_some() =>
                    {
                        if let (Some(old), Some(current)) = (&row.fork, fork)
                            && (old.schema != current.schema
                                || old.directory.table_id != current.directory.table_id)
                        {
                            return Err(Error::conflict("fork table replaced"));
                        }
                        if row.phase == Creating {
                            if let Some(map) = &cover {
                                let found = self.discover_branch(&row, map)?;
                                if let Some(binding) = &row.fork {
                                    let owners = binding.owners()?;
                                    if found.keys().any(|group| !owners.contains(group)) {
                                        return Err(Error::conflict("unexpected fork participant"));
                                    }
                                } else if found.iter().any(|(&g, &s)| {
                                    g != placement.participant.group || s != placement.shard
                                }) {
                                    return Err(Error::conflict("branch placement changed"));
                                }
                            }
                            return Ok(Some(row));
                        }
                        row
                    }
                    _ => return Err(Error::conflict("branch ID reserved")),
                }
            }
            Err(e) => return Err(e),
        };
        // Check all physical mounts under the hold, then repeat under the
        // catalog lock at installation. No decision I/O inside that lock.
        if let Some(frame) = existing {
            self.verify_origin_slot(&hold)?;
            if store.get_branch(&req.branch_id)? != *frame {
                return Err(Error::conflict("legacy lineage changed"));
            }
        } else {
            crate::runtime::rdb::branch_inventory(&self.router, store.store(), &req.branch_id)?;
            if let Some(cover) = &cover
                && !self.discover_branch(&hold, cover)?.is_empty()
            {
                return Err(Error::conflict("branch already exists"));
            }
        }
        hold.successor(Creating)?
            .publish(port, Some(&hold))
            .map(Some)
    }
}

impl BranchWriterPort for MicroStoreTableRouter {
    fn reserve_install(
        &self,
        req: &contracts::branch::CreateBranchReq,
        store_id: [u8; 16],
        lineage: &[u8],
    ) -> Result<Option<BranchReservation>> {
        self.reserve_bound_install(req, store_id, lineage, None, None)
    }

    fn reserve_existing(
        &self,
        observed: &contracts::branch::BranchRef,
        store_id: [u8; 16],
        lineage: &[u8],
    ) -> Result<Option<BranchReservation>> {
        let request = contracts::branch::CreateBranchReq {
            branch_id: observed.branch_id.clone(),
            parent_branch: observed.parent_branch.clone(),
            scope: observed.scope.clone(),
            as_of: None,
            owner: observed.owner.clone(),
        };
        self.reserve_bound_install(&request, store_id, lineage, None, Some(observed))
    }
    fn reserve_release(
        &self,
        install: &BranchReservation,
        store_id: [u8; 16],
    ) -> Result<BranchReservation> {
        let shard = install.placement.shard;
        let cover = self
            .config
            .enrolled
            .then(|| self.branch_cover())
            .transpose()?;
        let placement = match &cover {
            Some(map) => map.placement(
                self.decision_authority()?.ok_or(Error::FeatureNotActive)?,
                shard,
            ),
            None => self.direct_branch_placement(shard)?,
        };
        if install.phase != BranchPhase::Creating
            || placement.participant.group != install.placement.participant.group
            || placement.participant.term < install.placement.participant.term
            || self
                .router
                .shard_by_id(shard)
                .is_none_or(|s| s.is_fenced() || s.store_id() != store_id)
        {
            return Err(Error::conflict("branch placement changed"));
        }
        let live = install.successor(BranchPhase::Live)?;
        let current = self
            .branch_decision(BranchDecision::Read(install.branch.clone()))?
            .ok_or_else(|| Error::conflict("missing branch decision"))?;
        if current.phase == BranchPhase::Deleting && current.follows(Some(&live)) {
            return Ok(current);
        }
        if current != *install && current != live {
            return Err(Error::conflict("branch replaced"));
        }
        if let Some(map) = &cover {
            let found = self.discover_branch(&current, map)?;
            if found.get(&placement.participant.group) != Some(&shard)
                || match &install.fork {
                    Some(binding) => {
                        found.keys().copied().collect::<BTreeSet<_>>() != binding.owners()?
                    }
                    None => found.len() != 1,
                }
            {
                return Err(Error::conflict("branch membership changed"));
            }
        }
        if current == *install {
            if install.fork.is_some() {
                return Err(Error::conflict("fork awaiting verification"));
            }
            live.clone().publish(self, Some(install))?;
        }
        let mut deleting = live.successor(BranchPhase::Deleting)?;
        deleting.placement = placement;
        let mut hash = blake3::Hasher::new_derive_key("gamja branch release v1");
        hash.update(&install.encode()?);
        deleting
            .operation
            .copy_from_slice(&hash.finalize().as_bytes()[..16]);
        deleting.publish(self, Some(&live))
    }
}

/// The decision bucket routes a reservation, never the physical inventory.
/// A partial, ambiguous, moving or unavailable cover cannot produce absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BranchCover {
    epoch: u64,
    revision: u64,
    groups: BTreeMap<ReplicaGroupId, (contracts::replication::ReplicaId, AuthorityTerm)>,
}

impl BranchCover {
    fn from_map(map: &contracts::controller::ClusterMapEpoch) -> Result<Self> {
        map.validate()?;
        let unavailable = || Error::conflict("incomplete branch topology");
        if map.epoch == 0
            || map.revision == 0
            || map.replica_groups.is_empty()
            || !map.unavailable_replicas.is_empty()
        {
            return Err(unavailable());
        }
        let mut registered = BTreeSet::new();
        for agent in &map.agents {
            if agent.node_state != contracts::agent::NodeState::Active
                || !registered.insert(agent.replica_id)
            {
                return Err(unavailable());
            }
        }
        let mut groups = BTreeMap::new();
        let mut members = BTreeSet::new();
        for group in &map.replica_groups {
            if group.sub_quorum_fail_closed
                || !group.members.contains(&group.leader_replica)
                || groups
                    .insert(group.group_id, (group.leader_replica, group.term))
                    .is_some()
            {
                return Err(unavailable());
            }
            members.extend(group.members.iter().copied());
        }
        if members != registered {
            return Err(unavailable());
        }
        Ok(Self {
            epoch: map.epoch,
            revision: map.revision,
            groups,
        })
    }

    pub(crate) fn fork_request(
        &self,
        hold: &BranchReservation,
        group: ReplicaGroupId,
        op: branch_rpc::TableForkOp,
    ) -> Result<branch_rpc::TableForkRequest> {
        let term = self
            .groups
            .get(&group)
            .ok_or_else(|| Error::conflict("original fork owner unavailable"))?
            .1;
        Ok(branch_rpc::TableForkRequest {
            hold: hold.clone(),
            target: DecisionAuthority { group, term },
            epoch: self.epoch,
            revision: self.revision,
            op,
        })
    }

    fn placement(&self, participant: DecisionAuthority, shard: u32) -> BranchPlacement {
        BranchPlacement {
            participant,
            shard,
            epoch: self.epoch,
            revision: self.revision,
        }
    }
}

impl MicroStoreTableRouter {
    /// An Inspect record is exclusive, but not proof of absence. A takeover
    /// repeats discovery against the current topology under the same record.
    pub(crate) fn inspect_orphan(
        &self,
        observation: contracts::branch::LegacyObservation,
    ) -> Result<Option<contracts::branch::OrphanHold>> {
        use BranchPhase::*;
        let id = &observation.id;
        if id.is_main() || observation.digest == [0; 32] {
            return Err(Error::Unauthorized);
        }
        let placement = self.projection_placement(self.router.primary_shard().shard_id)?;
        let candidate = |revision| BranchReservation {
            branch: id.as_str().into(),
            revision,
            incarnation: revision,
            operation: observation.operation(revision),
            placement,
            retirement: None,
            fork: None,
            phase: Inspect,
        };
        let hold = match candidate(1).publish(self, None) {
            Ok(created) => created,
            Err(Error::Conflict(_)) => {
                let current = self
                    .branch_decision(BranchDecision::Read(id.as_str().into()))?
                    .ok_or_else(|| Error::conflict("missing orphan hold"))?;
                match current.phase {
                    Inspect if current.operation == observation.operation(current.incarnation) => {
                        current
                    }
                    Vacant
                        if current.retirement.is_none()
                            && current.operation != observation.operation(current.incarnation) =>
                    {
                        candidate(current.successor(Inspect)?.revision)
                            .publish(self, Some(&current))?
                    }
                    _ => return Ok(None),
                }
            }
            Err(err) => return Err(err),
        };
        let proof = contracts::branch::OrphanHold {
            observation,
            reservation: hold,
        };
        proof.validate()?;
        if let Some(placement) = self.legacy_location(&proof)? {
            let hold = &proof.reservation;
            if hold.revision == hold.incarnation {
                let mut bound = hold.successor(Inspect)?;
                bound.placement = placement;
                bound.publish(self, Some(hold))?;
            } else if hold.placement.participant.group != placement.participant.group
                || hold.placement.shard != placement.shard
            {
                return Err(Error::conflict("legacy placement changed"));
            }
            return Ok(None);
        }
        Ok(Some(proof))
    }

    fn legacy_location(
        &self,
        proof: &contracts::branch::OrphanHold,
    ) -> Result<Option<BranchPlacement>> {
        let hold = &proof.reservation;
        let (coverage, _) = self.owner_coverage()?;
        if coverage.epoch < hold.placement.epoch
            || coverage.revision < hold.placement.revision
            || !coverage.groups.iter().any(|a| {
                a.group == hold.placement.participant.group
                    && a.term >= hold.placement.participant.term
            })
        {
            return Err(Error::conflict("orphan coordinator unavailable"));
        }
        if self.config.enrolled {
            // Row-only table splits do not transfer catalog frames. Probe the
            // entire source and destination roster under the retained hold.
            let cover = self.branch_cover()?;
            if (cover.epoch, cover.revision) != (coverage.epoch, coverage.revision) {
                return Err(Error::conflict("orphan topology changed"));
            }
            let found = self.discover_branch(hold, &cover)?;
            if found.len() > 1 {
                return Err(Error::conflict("ambiguous legacy branch"));
            }
            return found
                .into_iter()
                .next()
                .map(|(group, shard)| {
                    let participant = coverage
                        .groups
                        .iter()
                        .find(|a| a.group == group)
                        .ok_or_else(|| Error::conflict("legacy owner missing from coverage"))?;
                    Ok(cover.placement(*participant, shard))
                })
                .transpose();
        }
        let router = crate::runtime::rdb::MicroStoreRdbRouter {
            router: self.router.clone(),
        };
        let _writer = self
            .router
            .branch_frame_format()
            .mounted_writer()?
            .ok_or(model::Error::FeatureNotActive)?;
        let found = rdb::storage::branch_io::RdbBranchAdapter::inspect_quiescent(
            &router,
            &proof.observation.id,
        )?;
        if self.owner_coverage()?.0 != coverage
            || !self.current_hold(&InventoryHold::Branch(hold.clone()))?
        {
            return Err(Error::conflict("orphan discovery lost authority"));
        }
        found
            .map(|(store, _)| {
                let shard = self
                    .router
                    .shards()
                    .iter()
                    .find(|s| s.store_id() == store.id())
                    .ok_or_else(|| Error::conflict("legacy mount changed"))?
                    .shard_id;
                self.direct_branch_placement(shard)
            })
            .transpose()
    }

    /// Only authenticated Console can attest the retained consumed ticket.
    /// Full-record CAS makes identical retries safe and rejects stale finalizers.
    pub(crate) fn finalize_orphan(&self, proof: &contracts::branch::OrphanHold) -> Result<()> {
        proof.validate()?;
        let hold = &proof.reservation;
        let released = hold.successor(BranchPhase::Vacant)?;
        let current = self
            .branch_decision(BranchDecision::Read(hold.branch.clone()))?
            .ok_or(Error::NotFound)?;
        if current == released {
            return Ok(());
        }
        if current != *hold || self.legacy_location(proof)?.is_some() {
            return Err(Error::conflict("orphan reservation changed"));
        }
        released.publish(self, Some(hold)).map(drop)
    }

    pub(crate) fn owner_coverage(
        &self,
    ) -> Result<(contracts::branch_rpc::OwnerCoverage, DecisionAuthority)> {
        use contracts::branch_rpc::OwnerCoverage;
        if !self.router.branch_frame_format().qualified_owners() {
            return Err(Error::FeatureNotActive);
        }
        if !self.config.enrolled {
            let p = self.direct_branch_placement(0)?;
            return Ok((
                OwnerCoverage {
                    epoch: p.epoch,
                    revision: p.revision,
                    groups: vec![p.participant],
                },
                p.participant,
            ));
        }
        let local = self.decision_authority()?.ok_or(Error::FeatureNotActive)?;
        let cover = self.branch_cover()?;
        if cover.groups.get(&local.group).map(|v| v.1) != Some(local.term) {
            return Err(Error::conflict("inventory primary changed"));
        }
        Ok((
            OwnerCoverage {
                epoch: cover.epoch,
                revision: cover.revision,
                groups: cover
                    .groups
                    .into_iter()
                    .map(|(group, (_, term))| DecisionAuthority { group, term })
                    .collect(),
            },
            local,
        ))
    }

    pub(crate) fn branch_cover(&self) -> Result<BranchCover> {
        use contracts::controller::{
            BRANCH_FRAME_V2, BRANCH_QUALIFIED_OWNER_V1, WatchTopologyDeltaRequest,
        };
        let (controller, replica) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or_else(|| Error::conflict("missing branch placement authority"))?;
        let reply = controller.watch_topology_delta(&WatchTopologyDeltaRequest {
            since_revision: 0,
            wait_timeout_ms: 0,
            max_delta_entries: None,
            snapshot_cursor: None,
        })?;
        let gates = reply.active_features.ok_or(Error::FeatureNotActive)?;
        if ![BRANCH_FRAME_V2, BRANCH_QUALIFIED_OWNER_V1]
            .iter()
            .all(|gate| gates.iter().any(|s| s == gate))
        {
            return Err(Error::FeatureNotActive);
        }
        let map = reply
            .full_snapshot
            .ok_or_else(|| Error::conflict("missing branch topology"))?;
        if reply.next_snapshot_cursor.is_some()
            || reply.delta.is_some()
            || (reply.epoch, reply.revision) != (map.epoch, map.revision)
        {
            return Err(Error::conflict("partial branch topology"));
        }
        let cover = BranchCover::from_map(&map)?;
        let local = self
            .decision_authority()?
            .ok_or_else(|| Error::conflict("missing branch primary"))?;
        if cover.groups.get(&local.group) != Some(&(*replica, local.term)) {
            return Err(Error::conflict("stale branch primary"));
        }
        Ok(cover)
    }

    pub(crate) fn check_fork_target(&self, req: &branch_rpc::TableForkRequest) -> Result<()> {
        if let branch_rpc::TableForkOp::Create(create) | branch_rpc::TableForkOp::Verify(create) =
            &req.op
        {
            let bytes =
                serde_json::to_vec(create).map_err(|_| Error::corruption("branch request"))?;
            if Self::install_digest(
                req.hold.placement.participant.group.0,
                req.hold.incarnation,
                &[],
                &bytes,
            ) != req.hold.operation
            {
                return Err(Error::conflict("fork request changed"));
            }
        }
        let cover = self.branch_cover()?;
        if (cover.epoch, cover.revision) != (req.epoch, req.revision)
            || self.decision_authority()? != Some(req.target)
            || self
                .branch_decision(BranchDecision::Read(req.hold.branch.clone()))?
                .as_ref()
                != Some(&req.hold)
        {
            return Err(Error::conflict("stale table fork participant"));
        }
        Ok(())
    }

    pub(crate) fn projection_placement(&self, shard: u32) -> Result<BranchPlacement> {
        if self.config.enrolled {
            Ok(self.branch_cover()?.placement(
                self.decision_authority()?.ok_or(Error::FeatureNotActive)?,
                shard,
            ))
        } else {
            self.direct_branch_placement(shard)
        }
    }

    pub(crate) fn verify_origin_slot(&self, row: &BranchReservation) -> Result<()> {
        let p = row.placement;
        if self.config.enrolled {
            let found = self.discover_branch(row, &self.branch_cover()?)?;
            if found.len() != 1 || found.get(&p.participant.group) != Some(&p.shard) {
                return Err(Error::conflict("ambiguous origin placement"));
            }
        } else {
            let shard = self.router.shard_by_id(p.shard).ok_or(Error::NotFound)?;
            rdb::storage::branch_io::RdbBranchAdapter::inspect_local(
                &crate::runtime::rdb::MicroStoreRdbRouter {
                    router: self.router.clone(),
                },
                Some(shard.branch_store().store()),
                &contracts::branch::BranchId::parse(&row.branch)?,
            )?
            .ok_or(Error::NotFound)?;
        }
        Ok(())
    }

    fn current_hold(&self, hold: &InventoryHold) -> Result<bool> {
        Ok(match hold {
            InventoryHold::Branch(row) => {
                self.branch_decision(BranchDecision::Read(row.branch.clone()))?
                    .as_ref()
                    == Some(row)
            }
            InventoryHold::Projection(pin) => {
                ProjectionClaim::lookup(self, &pin.id)?.as_ref() == Some(pin)
            }
        })
    }

    fn local_projection_slot(&self, pin: &ProjectionClaim) -> Result<Option<u32>> {
        let key = pool::microstore::projection_route_key(pin.id.as_bytes());
        let local = self.projection_placement(pin.placement.shard)?;
        if self.router.is_key_pinned(&key)
            && (self.router.shard_for_key_healthy(&key)?.shard_id != pin.placement.shard
                || local.participant.group != pin.placement.participant.group)
        {
            return Err(Error::conflict("conflicting projection pin"));
        }
        let mut found = None;
        for shard in self.router.shards().iter() {
            shard.check_healthy()?;
            let store = shard.projection_store();
            let stamp = store.projection_stamp(&pin.id)?;
            if (stamp.as_ref().is_some_and(|s| {
                s.phase == BranchPhase::Creating || s.incarnation >= pin.incarnation
            }) || store.has_catalog_entry(&pin.id)?)
                && found.replace(shard.shard_id).is_some()
            {
                return Err(Error::conflict("duplicate projection mount"));
            }
        }
        Ok(found)
    }

    pub(crate) fn check_projection_slot(&self, pin: &ProjectionClaim) -> Result<()> {
        let here = self.projection_placement(pin.placement.shard)?;
        if here.participant.group != pin.placement.participant.group
            || here.participant.term < pin.placement.participant.term
            || here.epoch < pin.placement.epoch
            || here.revision < pin.placement.revision
        {
            return Err(Error::conflict("projection placement changed"));
        }
        let hold = InventoryHold::Projection(pin.clone());
        let occupied = if self.config.enrolled {
            let cover = self.branch_cover()?;
            !self.discover_mounts(&hold, &cover)?.is_empty()
        } else {
            if !self.current_hold(&hold)? {
                return Err(Error::conflict("projection decision changed"));
            }
            self.local_projection_slot(pin)?.is_some()
        };
        if occupied {
            return Err(Error::conflict("projection ID already mounted"));
        }
        Ok(())
    }

    fn probe_mounts(
        &self,
        authority: DecisionAuthority,
        hold: &InventoryHold,
        epoch: u64,
        revision: u64,
    ) -> Result<DecisionReply> {
        let validate = || -> Result<()> {
            let cover = self.branch_cover()?;
            if (cover.epoch, cover.revision) != (epoch, revision)
                || self.decision_authority()? != Some(authority)
                || !self.current_hold(hold)?
            {
                return Err(Error::conflict("stale branch inventory request"));
            }
            Ok(())
        };
        validate()?;

        let mounts = self.router.shards().to_vec();
        let mut digest = blake3::Hasher::new_derive_key("gamja branch inventory v1");
        digest.update(&match hold {
            InventoryHold::Branch(b) => b.encode()?,
            InventoryHold::Projection(p) => p.encode()?,
        });
        let mut identities = BTreeSet::new();
        let mut shards = BTreeSet::new();
        for shard in &mounts {
            shard.check_healthy()?;
            if !identities.insert(shard.store_id()) || !shards.insert(shard.shard_id) {
                return Err(Error::conflict("ambiguous branch mount"));
            }
            digest.update(&shard.shard_id.to_be_bytes());
            digest.update(&shard.store_id());
        }
        let location = match hold {
            InventoryHold::Branch(row) => {
                let id = contracts::branch::BranchId::parse(&row.branch)?;
                let _writer = self
                    .router
                    .branch_frame_format()
                    .mounted_writer()?
                    .ok_or(model::Error::FeatureNotActive)?;
                let found = rdb::storage::branch_io::RdbBranchAdapter::inspect_quiescent(
                    &crate::runtime::rdb::MicroStoreRdbRouter {
                        router: self.router.clone(),
                    },
                    &id,
                )?;
                found
                    .map(|(store, _)| {
                        mounts
                            .iter()
                            .find(|s| Arc::ptr_eq(&s.engine_composition_store().0, &store))
                            .map(|s| s.shard_id)
                            .ok_or_else(|| Error::conflict("branch mount replaced"))
                    })
                    .transpose()?
            }
            InventoryHold::Projection(pin) => self.local_projection_slot(pin)?,
        };
        validate()?;
        let current = self.router.shards();
        if mounts.is_empty()
            || mounts.len() != current.len()
            || mounts.iter().zip(current.iter()).any(|(a, b)| {
                !Arc::ptr_eq(a, b) || b.is_fenced() || b.engine_composition_store().0.is_draining()
            })
        {
            return Err(Error::conflict("branch mounts changed"));
        }
        Ok(DecisionReply::BranchInventory {
            authority,
            epoch,
            revision,
            evidence: *digest.finalize().as_bytes(),
            location,
        })
    }

    pub(crate) fn discover_branch(
        &self,
        hold: &BranchReservation,
        cover: &BranchCover,
    ) -> Result<BTreeMap<ReplicaGroupId, u32>> {
        self.discover_mounts(&InventoryHold::Branch(hold.clone()), cover)
    }
    fn discover_mounts(
        &self,
        hold: &InventoryHold,
        cover: &BranchCover,
    ) -> Result<BTreeMap<ReplicaGroupId, u32>> {
        let mut observations = BTreeMap::new();
        // Re-read every participant, including the source and destination of
        // any range transfer. No majority, preferred owner or ready subset.
        for pass in 0..2 {
            for (&group, &(_, term)) in &cover.groups {
                let authority = DecisionAuthority { group, term };
                let probe = DecisionRequest::Branch {
                    authority: Some(authority),
                    request: Box::new(BranchDecision::Probe {
                        hold: Box::new(hold.clone()),
                        epoch: cover.epoch,
                        revision: cover.revision,
                    }),
                };
                let reply = if group == self.config.group_id {
                    self.decision(&probe)?
                } else {
                    self.decision_routes.remote(group)?.decision(&probe)?
                };
                let DecisionReply::BranchInventory {
                    authority: served,
                    epoch,
                    revision,
                    evidence,
                    location,
                } = reply
                else {
                    return Err(Error::outcome_unknown("missing branch inventory"));
                };
                if served != authority
                    || (epoch, revision) != (cover.epoch, cover.revision)
                    || (pass == 1 && observations.get(&group) != Some(&(evidence, location)))
                {
                    return Err(Error::conflict("unstable branch inventory"));
                }
                observations.insert(group, (evidence, location));
            }
        }
        if self.branch_cover()? != *cover || !self.current_hold(hold)? {
            return Err(Error::conflict("branch discovery lost reservation"));
        }
        Ok(observations
            .into_iter()
            .filter_map(|(group, (_, slot))| slot.map(|s| (group, s)))
            .collect())
    }
}
