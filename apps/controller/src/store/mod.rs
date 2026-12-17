//! Durable `gamja-controller` state store:
//! - 64 MiB sparse `volume::Store` + `volume::kv::Database` (`NAMESPACE = b"gamja-controller"`)
//! - Bounded 4 MiB segmented `replication::CatchupLog` (`catchup/`) for Raft quorum replication
//! - Wait-free `ArcSwap<ControllerReadSnapshot>` read projections separated from writer/WAL I/O
//! - Zero `pool` dependency, zero external database.

mod apply;
mod commands;
mod hook_progress;
pub mod publication;
pub use hook_progress::{HookRegistration, HookTarget, PinnedEvent};
mod platform_ownership;
mod queries;
mod queries_ops;
mod queries_topology;
pub use queries_topology::TopologyWatch;
mod replica_term_policy;
mod replication;
mod snapshot;
mod typed;
#[cfg(test)]
pub(crate) use typed::OUTBOX_DECODES;

#[cfg(test)]
mod platform_id_tests;
#[cfg(test)]
mod test_seed;
#[cfg(test)]
mod tests;

pub use commands::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, ApplyOutcome, ClientDedupRecord, CommandDomain,
    ControllerCommand, CreateGenerationTableCmd, DeduplicatedCommand, RaftMeta,
    RecordPromotionAuditCmd, RejectedKind, RenewSourceCert, RestoreGroupQuorumCmd,
    RestoreWormSnapshotCmd, RevokeCertCmd, RotateScimTokenCmd, StoredExternalAuthConfig,
    StoredGenerationTable, TableSchemaPublication, TableSplitOp, TableSplitPhase,
};
pub use queries::PeerCertCheck;
pub(crate) use replica_term_policy::{PrimaryClaimOutcome, ReplicaTermPolicy};
pub use snapshot::{
    AgentsSnapshot, PartitionDirectory, TableCatalog, default_cluster_feature_gate,
};
pub(crate) use typed::{TypedKvCodec, TypedStoreTable};

use crate::{
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
    config::{DEFAULT_STATE_CAPACITY_BYTES, MIN_STATE_CAPACITY_BYTES},
};
use ::replication::CatchupLog;
use arc_swap::ArcSwap;
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, PlatformTableIdRecord, TableSchema},
};
use model::{Error, Result};
use snapshot::{ControllerReadSnapshot, build_snapshot_from_db};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for controller durable store.
use std::{
    fs, io,
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};
use volume::kv::{Database, TableDefinition};
use volume::{Limits, Store, device::Group};

pub(crate) fn agent_version(agent: &AgentRecord) -> &str {
    agent.last_status.as_ref().map_or("", |s| &s.version)
}

// Version's total ordering also compares build metadata, which is not precedence.
pub(crate) fn meets(version: Option<&semver::Version>, floor: &semver::Version) -> bool {
    version.is_some_and(|v| !v.cmp_precedence(floor).is_lt())
}

pub(crate) fn operator_restricted(state: NodeState) -> bool {
    matches!(
        state,
        NodeState::Maintenance | NodeState::Cordoned | NodeState::Draining
    )
}

pub(crate) fn pending_fence(agent: &AgentRecord) -> bool {
    operator_restricted(agent.node_state)
        && agent
            .last_status
            .as_ref()
            .is_some_and(|status| status.node_state == NodeState::Fenced)
}

pub(crate) fn healthy(agent: &AgentRecord) -> bool {
    matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) && !pending_fence(agent)
}

pub(crate) fn group_health(
    group: &ReplicaGroupRecord,
    healthy: &std::collections::HashSet<ReplicaId>,
) -> (usize, usize) {
    (
        group
            .members
            .iter()
            .filter(|id| healthy.contains(id))
            .count(),
        contracts::replication::quorum_size(group.members.len()),
    )
}

/// KV database namespace for `gamja-controller` state.
pub const NAMESPACE: &[u8] = b"gamja-controller";

/// Default sparse `volume::Store` backing capacity (64 MiB).
pub const STATE_CAPACITY_BYTES: u64 = DEFAULT_STATE_CAPACITY_BYTES;

/// Bounded `TopologyDelta` history ring buffer capacity.
pub const MAX_DELTA_RING: usize = 4096;

/// Bounded local catch-up log ceiling (4 MiB).
pub const MAX_CATCHUP_LOG_BYTES: usize = 4 * 1024 * 1024;

pub(super) const MAX_RECORDS: u64 = 65_536;
pub(super) const COMMAND_MUTATION_TAG: &[u8] =
    model::binary::Magic::ControllerCommandMutation.as_bytes();

pub(super) const RAFT_META_TABLE: TypedStoreTable<RaftMeta> =
    TypedStoreTable::new("raft_meta", "corrupt raft_meta record");
pub(super) const AGENTS_TABLE: TypedStoreTable<AgentRecord> =
    TypedStoreTable::new("agents", "corrupt agents record");
pub(super) const REPLICA_GROUPS_TABLE: TypedStoreTable<ReplicaGroupRecord> =
    TypedStoreTable::new("replica_groups", "corrupt replica_groups record");
pub(super) const CA_STATE_TABLE: TypedStoreTable<CaRootRecord> =
    TypedStoreTable::new("ca_state", "corrupt ca_state root record");
pub(super) const ISSUED_CERTS_TABLE: TypedStoreTable<IssuedCertRecord> =
    TypedStoreTable::new("issued_certs", "corrupt issued_certs record");
pub(super) const JOIN_TOKENS_TABLE: TypedStoreTable<JoinTokenRecord> =
    TypedStoreTable::new("join_tokens", "corrupt join_tokens record");
pub(crate) const AUDIT_LOG_TABLE: TypedStoreTable<AuditEntry> =
    TypedStoreTable::new("audit_log", "corrupt audit_log entry JSON");
pub(super) const AUDIT_LOG: TableDefinition<&[u8], &[u8]> = AUDIT_LOG_TABLE.def();
pub(super) const TABLE_CATALOG_TABLE: TypedStoreTable<TableSchema> =
    TypedStoreTable::new("table_catalog", "corrupt table_catalog record");
pub(super) const RAG_BINDINGS: TypedStoreTable<contracts::table::RagBinding> =
    TypedStoreTable::new("rag_binding", "corrupt rag_binding record");
pub(super) const TABLE_GENERATIONS_TABLE: TypedStoreTable<StoredGenerationTable> =
    TypedStoreTable::new("table_generations", "corrupt table_generations record");
pub(super) const PARTITION_DIRECTORIES_TABLE: TypedStoreTable<PartitionDirectorySnapshot> =
    TypedStoreTable::new(
        "partition_directories",
        "corrupt partition_directories record",
    );
/// Versioned platform-table name -> catalog `TableId` bindings (#889), keyed by table name.
pub(super) const PLATFORM_TABLE_IDS_TABLE: TypedStoreTable<PlatformTableIdRecord> =
    TypedStoreTable::new("platform_table_ids", "corrupt platform_table_ids record");
pub(super) const TABLE_SPLIT_OPS_TABLE: TypedStoreTable<TableSplitOp> =
    TypedStoreTable::new("table_split_ops", "corrupt table_split_ops record");
pub(super) const TABLE_SCHEMA_PUBLICATIONS_TABLE: TypedStoreTable<TableSchemaPublication> =
    TypedStoreTable::new(
        "table_schema_publications",
        "corrupt table_schema_publications record",
    );
pub(super) const PLACEMENT_POLICIES_TABLE: TypedStoreTable<PlacementPolicyRecord> =
    TypedStoreTable::new("placement_policies", "corrupt placement_policies record");
pub(super) const OUTBOX_EVENTS_TABLE: TypedStoreTable<OutboxEventRecord> =
    TypedStoreTable::new("outbox_events", "corrupt outbox_events record");
pub(super) const HOOK_CONFIGS_TABLE: TypedStoreTable<HookRegistration> =
    TypedStoreTable::new("hook_configs", "corrupt hook_configs record");
pub(crate) const OUTBOX_DISPATCH_BATCH_LIMIT: usize = 64;
const HOOK_BATCH: TypedStoreTable<OutboxEventRecord> =
    TypedStoreTable::new("hook_batch", "corrupt hook batch record");
const HOOK_OUTCOMES: TypedStoreTable<HookTarget> =
    TypedStoreTable::new("hook_outcomes", "corrupt hook target");
pub(super) const HOOK_DLQ_TABLE: TypedStoreTable<HookDlqEntry> =
    TypedStoreTable::new("hook_dlq", "corrupt hook_dlq record");
pub(super) const TENANT_QUOTAS_TABLE: TypedStoreTable<TenantQuota> =
    TypedStoreTable::new("tenant_quotas", "corrupt tenant_quotas record");
pub(super) const ILM_POLICIES_TABLE: TypedStoreTable<IlmPolicy> =
    TypedStoreTable::new("ilm_policies", "corrupt ilm_policies record");
pub(super) const SNAPSHOT_SCHEDULES_TABLE: TypedStoreTable<SnapshotSchedule> =
    TypedStoreTable::new("snapshot_schedules", "corrupt snapshot_schedules record");
pub(super) const CLIENT_DEDUP_TABLE: TypedStoreTable<ClientDedupRecord> =
    TypedStoreTable::new("client_dedup", "corrupt client_dedup record");
pub(super) const CLIENT_DEDUP_RING: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("client_dedup_ring");
pub(super) const OPS_STATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ops_state");

pub(super) const COMMAND_CODEC: TypedKvCodec<ControllerCommand> =
    TypedKvCodec::new("corrupt ControllerCommand JSON");
pub(super) const FEATURE_GATE_CODEC: TypedKvCodec<ClusterFeatureGate> =
    TypedKvCodec::new("corrupt ops_state feature_gate record");
pub(super) const EXTERNAL_AUTH_CODEC: TypedKvCodec<StoredExternalAuthConfig> =
    TypedKvCodec::new("corrupt ops_state external_auth record");
pub(super) const SHIELD_POLICY_CODEC: TypedKvCodec<ShieldPolicy> =
    TypedKvCodec::new("corrupt ops_state shield_policy record");
pub(super) const SHIELD_ALERTS_TOTAL_CODEC: TypedKvCodec<u64> =
    TypedKvCodec::new("corrupt ops_state shield_alerts_total record");
pub(super) const WORM_LOCK_CODEC: TypedKvCodec<WormLockRecord> =
    TypedKvCodec::new("corrupt ops_state worm_lock record");
pub(super) const QUARANTINE_CODEC: TypedKvCodec<QuarantinedPrincipal> =
    TypedKvCodec::new("corrupt ops_state quarantine record");
pub(super) const SCRUB_IOPS_CODEC: TypedKvCodec<ScrubIopsLimitRecord> =
    TypedKvCodec::new("corrupt ops_state scrub_iops record");
pub(super) const REBALANCE_THROTTLE_CODEC: TypedKvCodec<RebalanceThrottleRecord> =
    TypedKvCodec::new("corrupt ops_state rebalance_throttle record");

pub(crate) const MAX_OUTBOX_EVENTS: usize = 4096;
pub const MAX_CLIENT_DEDUP_ENTRIES: usize = 4096;
pub(super) const META_KEY: &[u8] = b"meta";
pub(super) const CA_ROOT_KEY: &[u8] = b"root";
pub(super) const OPS_FEATURE_GATE_KEY: &[u8] = b"feature_gate";
pub(super) const OPS_EXTERNAL_AUTH_KEY: &[u8] = b"external_auth";

/// Durable controller storage engine (KV database + bounded 4 MiB catch-up log).
pub struct ControllerStore {
    pub(in crate::store) group_id: ReplicaGroupId,
    pub(in crate::store) replica_id: ReplicaId,
    pub(in crate::store) state_capacity_bytes: u64,
    pub(in crate::store) wal_syncs: Arc<AtomicU64>,
    pub(in crate::store) db: Database,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for controller durable store.
    pub(in crate::store) inner: Mutex<StoreInner>,
    pub(in crate::store) snapshot: ArcSwap<ControllerReadSnapshot>,
    pub(in crate::store) outbox_tx: tokio::sync::broadcast::Sender<u64>,
    #[cfg(test)]
    pub(in crate::store) fail_persist_term: std::sync::atomic::AtomicBool,
}

pub(in crate::store) struct StoreInner {
    pub(in crate::store) meta: RaftMeta,
    pub(in crate::store) log: CatchupLog,
    pub(in crate::store) allow_loopback_hooks: bool,
    pub(in crate::store) max_dedup_entries: usize,
    #[cfg(test)]
    pub(in crate::store) stage_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl ControllerStore {
    /// Open or initialize the controller's default 64 MiB sparse `volume::Store` + KV tables + catch-up log.
    pub fn open(state_dir: &Path, group_id: ReplicaGroupId, replica_id: ReplicaId) -> Result<Self> {
        Self::open_with_capacity(state_dir, group_id, replica_id, STATE_CAPACITY_BYTES)
    }

    /// Open or initialize the controller's sparse `volume::Store` with configurable `state_capacity_bytes`.
    pub fn open_with_capacity(
        state_dir: &Path,
        group_id: ReplicaGroupId,
        replica_id: ReplicaId,
        state_capacity_bytes: u64,
    ) -> Result<Self> {
        if !state_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "controller state_dir must be absolute".into(),
            ));
        }
        if state_capacity_bytes < MIN_STATE_CAPACITY_BYTES {
            return Err(Error::InvalidArgument(
                "controller state_capacity_bytes must be >= 4 MiB".into(),
            ));
        }
        fs::create_dir_all(state_dir)?;
        let store_path = state_dir.join("controller.img");
        let log_dir = state_dir.join("catchup");

        let volume_store = open_or_create_store(&store_path, state_capacity_bytes)?;
        let db = Database::raw(Arc::clone(&volume_store), NAMESPACE)?;
        let tx = db.begin_write()?;
        tx.open_table(RAFT_META_TABLE.def())?;
        tx.open_table(AGENTS_TABLE.def())?;
        tx.open_table(REPLICA_GROUPS_TABLE.def())?;
        tx.open_table(CA_STATE_TABLE.def())?;
        tx.open_table(ISSUED_CERTS_TABLE.def())?;
        tx.open_table(JOIN_TOKENS_TABLE.def())?;
        tx.open_table(AUDIT_LOG_TABLE.def())?;
        tx.open_table(TABLE_CATALOG_TABLE.def())?;
        tx.open_table(RAG_BINDINGS.def())?;
        tx.open_table(TABLE_GENERATIONS_TABLE.def())?;
        tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
        tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
        tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
        tx.open_table(publication::PENDING.def())?;
        tx.open_table(publication::CLOSED.def())?;
        tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
        tx.open_table(PLACEMENT_POLICIES_TABLE.def())?;
        tx.open_table(OUTBOX_EVENTS_TABLE.def())?;
        tx.open_table(HOOK_CONFIGS_TABLE.def())?;
        tx.open_table(HOOK_BATCH.def())?;
        tx.open_table(HOOK_OUTCOMES.def())?;
        tx.open_table(HOOK_DLQ_TABLE.def())?;
        tx.open_table(TENANT_QUOTAS_TABLE.def())?;
        tx.open_table(ILM_POLICIES_TABLE.def())?;
        tx.open_table(SNAPSHOT_SCHEDULES_TABLE.def())?;
        tx.open_table(CLIENT_DEDUP_TABLE.def())?;
        tx.open_table(CLIENT_DEDUP_RING)?;
        tx.open_table(OPS_STATE)?;
        tx.commit()?;

        let mut meta = read_raft_meta(&db)?;
        let log = CatchupLog::open(log_dir, volume_store, MAX_CATCHUP_LOG_BYTES as u64)?;
        let wal_syncs = log.sync_counter();
        let initial_snapshot = build_snapshot_from_db(&db, &meta, &log)?;
        // Deterministic on every replica (derived from replicated state); the next apply persists it.
        meta.next_table_id = initial_snapshot.topology.meta.next_table_id;
        let (outbox_tx, _) = tokio::sync::broadcast::channel(512);

        let store = Self {
            group_id,
            replica_id,
            state_capacity_bytes,
            wal_syncs,
            db,
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for controller durable store.
            inner: Mutex::new(StoreInner {
                meta,
                log,
                allow_loopback_hooks: false,
                max_dedup_entries: MAX_CLIENT_DEDUP_ENTRIES,
                #[cfg(test)]
                stage_hook: None,
            }),
            snapshot: ArcSwap::from_pointee(initial_snapshot),
            outbox_tx,
            #[cfg(test)]
            fail_persist_term: std::sync::atomic::AtomicBool::new(false),
        };

        // Replay any already-committed entries from catchup.log that had not yet applied to KV.
        let committed = store.raft_meta().committed_order;
        if committed > store.raft_meta().applied_order {
            let _ = store.apply_committed_up_to(committed)?;
        }
        Ok(store)
    }

    pub fn state_capacity_bytes(&self) -> u64 {
        self.state_capacity_bytes
    }

    pub fn set_allow_loopback_hooks(&self, allow: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.allow_loopback_hooks = allow;
        }
    }

    pub fn allow_loopback_hooks(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|guard| guard.allow_loopback_hooks)
    }

    /// Adjust the bounded client `request_id` deduplication ring capacity (`[1, MAX_CLIENT_DEDUP_ENTRIES]`).
    pub fn set_max_dedup_entries(&self, cap: usize) -> Result<()> {
        let mut guard = self.lock_inner()?;
        guard.max_dedup_entries = cap.clamp(1, MAX_CLIENT_DEDUP_ENTRIES);
        Ok(())
    }

    pub fn wal_sync_count(&self) -> u64 {
        self.wal_syncs.load(Ordering::Relaxed)
    }

    /// Adjust the in-memory delta ring capacity (bounded to `[1, MAX_DELTA_RING]`).
    pub fn set_max_delta_ring(&self, cap: usize) -> Result<()> {
        let mut guard = self.lock_inner()?;
        let capped = cap.clamp(1, MAX_DELTA_RING);
        let mut next = (*self.snapshot.load_full()).clone();
        next.topology.delta_ring.max_entries = capped;
        while next.topology.delta_ring.entries.len() > capped {
            next.topology.delta_ring.entries.pop_first();
        }
        let _ = &mut guard;
        self.snapshot.store(Arc::new(next));
        Ok(())
    }

    pub fn group_id(&self) -> ReplicaGroupId {
        self.group_id
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica_id
    }

    pub fn raft_meta(&self) -> RaftMeta {
        self.snapshot.load().topology.meta.clone()
    }

    pub fn last_log_cursor(&self) -> (u64, AuthorityTerm) {
        self.snapshot.load().topology.last_cursor
    }

    pub(in crate::store) fn lock_inner(&self) -> Result<MutexGuard<'_, StoreInner>> {
        self.inner
            .lock()
            .map_err(|_| Error::OutcomeUnknown("controller store mutex poisoned".into()))
    }

    pub(in crate::store) fn publish_cursor_snapshot(&self, guard: &StoreInner) {
        let next = self
            .snapshot
            .load()
            .with_cursor_and_meta(&guard.meta, &guard.log);
        self.snapshot.store(Arc::new(next));
    }

    #[cfg(test)]
    pub(crate) fn inject_persist_term_failure(&self, fail: bool) {
        self.fail_persist_term.store(fail, Ordering::SeqCst);
    }

    pub fn persist_term_and_vote(
        &self,
        new_term: u64,
        voted_for: Option<ReplicaId>,
    ) -> Result<RaftMeta> {
        let mut guard = self.lock_inner()?;
        if new_term < guard.meta.current_term {
            return Err(Error::Conflict("cannot regress persisted Raft term".into()));
        }
        #[cfg(test)]
        if self.fail_persist_term.load(Ordering::SeqCst) {
            return Err(Error::Io(io::Error::other(
                "injected persist_term_and_vote failure",
            )));
        }
        let mut next = guard.meta.clone();
        next.current_term = new_term;
        next.voted_for = voted_for;
        let tx = self.db.begin_write()?;
        save_raft_meta(&tx, &next)?;
        tx.commit()?;
        guard.meta = next.clone();
        self.publish_cursor_snapshot(&guard);
        Ok(next)
    }
}

fn open_or_create_store(path: &Path, capacity_bytes: u64) -> Result<Arc<Store>> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.is_dir()
    {
        fs::create_dir_all(parent)?;
    }
    let group = match Group::open(&[path.to_path_buf()]) {
        Ok(group) => group,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            match Group::create_image(path, capacity_bytes) {
                Ok(group) => group,
                Err(Error::Io(create_error))
                    if create_error.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Group::open(&[path.to_path_buf()])?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

fn read_raft_meta(db: &Database) -> Result<RaftMeta> {
    let tx = db.begin_read()?;
    read_raft_meta_in_read(&tx)
}

pub(super) fn read_raft_meta_in_read(tx: &volume::kv::ReadTransaction) -> Result<RaftMeta> {
    Ok(RAFT_META_TABLE.get_read(tx, META_KEY)?.unwrap_or_default())
}

pub(super) fn save_raft_meta(tx: &volume::kv::WriteTransaction<'_>, meta: &RaftMeta) -> Result<()> {
    RAFT_META_TABLE.put(tx, META_KEY, meta)
}

/// Compare registered voters independently of their reported order.
pub(crate) fn same_membership(lhs: &[ReplicaId], rhs: &[ReplicaId]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    if lhs == rhs {
        return true;
    }
    let mut a = lhs.to_vec();
    let mut b = rhs.to_vec();
    a.sort_unstable();
    b.sort_unstable();
    a == b
}
