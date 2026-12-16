//! Logical command domains and the replicated [`ControllerCommand`] state-machine enum.

mod metadata;

#[cfg(test)]
pub use metadata::{CommandAuditMode, CommandMetadata};

use super::types::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, CreateGenerationTableCmd, DeduplicatedCommand,
    RecordPromotionAuditCmd, RenewSourceCert, RestoreGroupQuorumCmd, RestoreWormSnapshotCmd,
    RevokeCertCmd, RotateScimTokenCmd,
};
use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    controller::{ErasurePolicyUpdate, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, HookDlqEntry, HookUpsertRequest},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{
        PartitionDirectorySnapshot, PlatformTableIdRecord, TableId, TableSchema, TableSchemaUpdate,
    },
};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

/// Durable phase of an in-flight online table partition split persisted in Raft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableSplitPhase {
    /// Split allocated and persisted before source fencing / target cutover.
    Preparing,
    /// Authoritative catch-up finished. Only idempotent target sealing remains before flip.
    Sealing,
    /// `FlipPartitionDirectory` committed atomically in Raft; source range purge must drain.
    Purging,
    /// Split aborted in Raft (flip guaranteed not committed); conditional source unfence pending.
    Aborting,
}

/// Durable pending schema revision committed in Raft before primary fan-out activation.
///
/// When enabling a stream, `UpdateTableSchema` stages `target_schema` here without mutating
/// `table_catalog` so `DescribeTable` never reports a stream active while any partition primary
/// still runs a disabled descriptor. Disablement instead publishes the disabled descriptor
/// before fan-out, preventing any primary from dropping events while the stream is
/// advertised as enabled. Once every primary applies `target_schema`,
/// `CompleteTableSchemaPublication` activates the target (if not already active)
/// and removes this record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchemaPublication {
    pub table_id: TableId,
    pub target_schema: TableSchema,
}

/// Durable controller Raft record for an in-flight online table partition split (B5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSplitOp {
    pub op_id: u64,
    pub owner_token: u64,
    pub table_id: TableId,
    pub expected_epoch: u64,
    pub expected_schema_version: u64,
    pub source_partition: contracts::table::PartitionRange,
    pub source_group: ReplicaGroupRecord,
    pub split_key: Vec<u8>,
    pub new_partition_id: contracts::table::PartitionId,
    pub target_group: ReplicaGroupRecord,
    pub phase: TableSplitPhase,
    pub started_at_ms: u64,
}

impl TableSplitOp {
    pub fn validate(&self) -> model::Result<()> {
        if self.op_id == 0 || self.owner_token == 0 {
            return Err(model::Error::InvalidArgument(
                "table split op_id and owner_token must be nonzero".into(),
            ));
        }
        self.table_id.validate()?;
        self.source_partition.validate()?;
        self.source_group.validate()?;
        self.new_partition_id.validate()?;
        self.target_group.validate()?;
        if self.source_partition.table_id != self.table_id {
            return Err(model::Error::InvalidArgument(
                "table split source_partition table_id mismatch".into(),
            ));
        }
        if self.split_key.is_empty()
            || self.split_key.len() > contracts::table::MAX_BOUNDARY_BYTES
            || self.split_key.as_slice() <= self.source_partition.start_key.as_slice()
            || self
                .source_partition
                .end_key
                .as_deref()
                .is_some_and(|end| self.split_key.as_slice() >= end)
        {
            return Err(model::Error::InvalidArgument(
                "table split_key must lie strictly inside source partition".into(),
            ));
        }
        if self.source_partition.group_id != self.source_group.group_id
            || self.source_group.group_id == self.target_group.group_id
            || self
                .source_group
                .members
                .iter()
                .any(|m| self.target_group.members.contains(m))
            || self.owner_token != self.op_id
            || self.expected_epoch == u64::MAX
            || self.source_partition.id == self.new_partition_id
        {
            return Err(model::Error::InvalidArgument(
                "invalid split ownership, epoch or group binding".into(),
            ));
        }
        Ok(())
    }
}

/// Logical ownership domain of a [`ControllerCommand`].
///
/// Groups the state-machine variants by subsystem so dispatch, pre-execution
/// validation, and metadata queries stay cohesive without altering the on-disk
/// Raft JSON wire representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandDomain {
    /// Leader barrier (`Noop`) and coalesced group-commit `Batch`.
    Control,
    /// Cluster Root CA, join tokens, certificate lifecycle, and expired PKI GC.
    Pki,
    /// Agent heartbeats, replica groups, placement policies, failover, and cluster epoch.
    Topology,
    /// Table schemas and partition directory epochs.
    Tables,
    /// Outbox events, webhooks/DLQ, quotas, ILM, snapshots, feature gates, external auth, throttles.
    Ops,
    /// Ransomware Shield policy, immutable WORM locks, and principal quarantine.
    Shield,
}

impl CommandDomain {
    /// All controller command domains in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Control,
        Self::Pki,
        Self::Topology,
        Self::Tables,
        Self::Ops,
        Self::Shield,
    ];

    /// Stable lowercase identifier for metrics, logs, and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Pki => "pki",
            Self::Topology => "topology",
            Self::Tables => "tables",
            Self::Ops => "ops",
            Self::Shield => "shield",
        }
    }
}

impl fmt::Display for CommandDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic state-machine command replicated inside `ReplicatedBatch`.
///
/// Oversized payloads and `AuditInput` fields are heap-boxed to keep `size_of::<ControllerCommand>()`
/// within a single 64-byte cache line across group-commit queues and `Batch` vectors while preserving
/// byte-for-byte identical internally tagged (`cmd`) JSON wire format.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerCommand {
    /// No-op barrier entry committed when a new leader takes office.
    Noop,
    /// Deduplicate execution of `command` by client `request_id` inside `ControllerStore` apply.
    Deduplicated(Box<DeduplicatedCommand>),
    /// Idempotently initialize the cluster Root CA in quorum KV state.
    InitCa { root: Box<CaRootRecord> },
    /// Persist a newly issued join token and append an audit entry.
    IssueJoinToken {
        record: Box<JoinTokenRecord>,
        audit: Box<AuditInput>,
    },
    /// Revoke an existing join token by ID and append an audit entry.
    RevokeJoinToken {
        token_id: [u8; 16],
        audit: Box<AuditInput>,
    },
    /// Atomically consume one use of a join token, advance `ca_state.next_serial`,
    /// record the issued certificate, and append an audit entry.
    EnrollCert {
        token_id: [u8; 16],
        now_ms: u64,
        cert_record: Box<IssuedCertRecord>,
        audit: Box<AuditInput>,
    },
    /// Atomically verify optional renewing source certificate eligibility against revocation,
    /// advance `ca_state.next_serial`, record a renewed cert, and append an audit entry.
    RenewCert {
        cert_record: Box<IssuedCertRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_cert: Option<Box<RenewSourceCert>>,
        audit: Box<AuditInput>,
    },
    /// Irreversibly revoke an issued peer certificate matching the active CA and persisted
    /// issuance record, committing the state transition and audit entry atomically.
    RevokeCert(Box<RevokeCertCmd>),
    /// Upsert an agent's heartbeat/topology record and bump discovery revision.
    UpsertAgent {
        record: Box<contracts::controller::AgentRecord>,
    },
    /// A compatible heartbeat requests release of a fence, never an operator restriction.
    ClearAgentFence {
        record: Box<contracts::controller::AgentRecord>,
    },
    /// Upsert a Tier 1 replica group record and bump discovery revision.
    UpsertReplicaGroup { record: Box<ReplicaGroupRecord> },
    /// Record an audited administrative action plus optional agent state / group updates.
    AdminAuditAndState {
        audit: Box<AuditInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_state_update: Option<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<Box<ReplicaGroupRecord>>,
    },
    /// Atomically commit Tier 1 failover/recovery group metadata, agent role/state flips,
    /// and an optional immutable BLAKE3 audit entry, bumping discovery revision.
    CommitFailoverUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_update: Option<Box<ReplicaGroupRecord>>,
        agent_updates: Vec<AgentRoleUpdate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Conditionally clear `sub_quorum_fail_closed` on a Tier 1 replica group when its
    /// persisted `(term, leader_replica, members)` still match the observed snapshot and it
    /// is currently fail-closed; rejects with `Conflict` otherwise so the caller recomputes.
    RestoreGroupQuorum(Box<RestoreGroupQuorumCmd>),
    TablePublication {
        step: crate::store::publication::Step,
    },
    /// Atomically create a table schema and its initial single-partition directory snapshot.
    CreateTable {
        schema: Box<TableSchema>,
        directory: Box<PartitionDirectorySnapshot>,
        replica_groups: Vec<ReplicaGroupRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Stage a revision-checked mutation of a committed table descriptor for primary fan-out.
    UpdateTableSchema {
        table_id: TableId,
        expected_schema_version: u64,
        update: TableSchemaUpdate,
    },
    /// Atomically activate a staged [`TableSchemaPublication`] in `table_catalog` once every
    /// partition primary at `expected_directory_epoch` has applied `schema_version`.
    CompleteTableSchemaPublication {
        table_id: TableId,
        schema_version: u64,
        expected_directory_epoch: u64,
    },
    /// Atomically delete a table schema and its partition directory snapshot.
    DeleteTable {
        table_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Place a newly allocated, empty platform table against committed topology.
    CreatePlatformTable {
        record: Box<PlatformTableIdRecord>,
        expected_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Bind platform-managed table names to catalog-allocated or adopted `TableId`s (#889).
    /// All-or-nothing: idempotent for identical bindings; any `TableIdConflict` rejects the batch.
    ReservePlatformTableIds {
        records: Vec<PlatformTableIdRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Create a hidden generation or provision the initial active generation of a policy.
    CreateGenerationTable(Box<CreateGenerationTableCmd>),
    /// Atomically CAS-swap `table_name: expected_old_table_id -> new_table_id` in `TABLE_CATALOG_TABLE`.
    SwapTableGeneration {
        table_name: String,
        expected_old_table_id: TableId,
        new_table_id: TableId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Resolve the table id only from the policy row in the applying transaction.
    DropBoundRagGeneration {
        policy_id: String,
        generation: u64,
        audit: Box<AuditInput>,
    },
    /// Drop a hidden generation outside the policy-owned namespace.
    DropGenerationTable {
        table_id: TableId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Persist a durable online partition split operation in Raft before issuing fencing RPCs.
    BeginTableSplit { op: Box<TableSplitOp> },
    /// Persist catch-up completion before retiring the replicated target import.
    SealTableSplit {
        table_id: TableId,
        op_id: u64,
        groups: Box<[ReplicaGroupRecord; 2]>,
    },
    /// Atomically abort a non-committed split operation in Raft before conditionally unfencing source.
    AbortTableSplit { table_id: TableId, op_id: u64 },
    /// Remove a completed or aborted split operation record after cleanup finishes.
    CompleteTableSplit { table_id: TableId, op_id: u64 },
    /// Atomically flip a table's partition directory epoch (e.g., after online partition split).
    FlipPartitionDirectory {
        table_id: TableId,
        expected_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        op_id: Option<std::num::NonZeroU64>,
        directory: Box<PartitionDirectorySnapshot>,
        replica_groups: Box<[ReplicaGroupRecord]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Coalesced group-commit batch executed inside a single Raft replication + single KV commit.
    Batch { commands: Vec<ControllerCommand> },
    /// 1-commit ClusterMap Epoch advancement (`E -> E+1`, `min_term = E+1`) fencing failed nodes
    /// and updating affected replica groups for parallel RPO=0 agent self-promotion.
    AdvanceClusterEpoch(Box<AdvanceClusterEpochCmd>),
    /// Record async batch RPO=0 quorum promotion results from surviving agents after epoch advance.
    RecordPromotionAudit(Box<RecordPromotionAuditCmd>),
    /// Persist or update a cluster placement and erasure policy record.
    UpsertPlacementPolicy {
        policy: Box<PlacementPolicyRecord>,
        audit: Box<AuditInput>,
    },
    /// Merge an erasure change into the latest placement record.
    UpdateErasurePolicy {
        update: Box<ErasurePolicyUpdate>,
        audit: Box<AuditInput>,
    },
    /// Atomically transition one or more agents' durable `NodeState` (e.g. Active <-> Degraded/Maintenance).
    SetAgentsState {
        updates: Vec<(contracts::replication::ReplicaId, NodeState)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit: Option<Box<AuditInput>>,
    },
    /// Append a CloudEvent to the persisted transactional outbox (`OUTBOX_EVENTS`).
    RecordOutboxEvent {
        event: Box<CloudEvent>,
        created_at_ms: u64,
    },
    /// Retain one bounded batch across outbox rollover until cursor commit.
    PinHookBatch { first: u64 },
    /// Monotonically advance the persisted webhook outbox dispatch cursor (`RAFT_META`).
    SetOutboxDispatchCursor { seq: u64 },
    /// Persist or update a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    UpsertHook {
        hook: Box<HookUpsertRequest>,
        audit: Box<AuditInput>,
    },
    /// Delete a webhook configuration (`HOOK_CONFIGS`) with audit trail.
    DeleteHook {
        hook_id: String,
        audit: Box<AuditInput>,
    },
    /// Record terminal progress atomically with any dead letter.
    CompleteHookTarget {
        target: Box<crate::store::HookTarget>,
        entry: Option<Box<HookDlqEntry<crate::store::PinnedEvent>>>,
    },
    /// Persist a dead-letter queue entry (`HOOK_DLQ`) after failed hook delivery.
    UpsertHookDlq { entry: Box<HookDlqEntry> },
    /// Remove a dead-letter queue entry (`HOOK_DLQ`) after successful replay.
    RemoveHookDlq { entry_id: String },
    /// Persist or update a tenant quota (`TENANT_QUOTAS`).
    UpsertTenantQuota {
        quota: Box<TenantQuota>,
        audit: Box<AuditInput>,
    },
    /// Persist or update an ILM lifecycle policy (`ILM_POLICIES`).
    UpsertIlmPolicy {
        policy: Box<IlmPolicy>,
        audit: Box<AuditInput>,
    },
    /// Persist or update a snapshot backup schedule (`SNAPSHOT_SCHEDULES`).
    UpsertSnapshotSchedule {
        schedule: Box<SnapshotSchedule>,
        audit: Box<AuditInput>,
    },
    /// Update cluster-wide mixed-version protocol feature gate (`OPS_STATE`) and emit outbox event.
    UpdateFeatureGate {
        gate: Box<contracts::ops::ClusterFeatureGate>,
        audit: Box<AuditInput>,
    },
    /// Persist or update live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings (`OPS_STATE`).
    UpsertExternalAuth {
        config: Box<contracts::ops::ControllerExternalAuthUpsertReq>,
        audit: Box<AuditInput>,
    },
    /// Persist rotated hashed SCIM 2.0 bearer token (`OPS_STATE`) with masked preview and audit trail.
    RotateScimToken(Box<RotateScimTokenCmd>),
    /// Persist or update the cluster Ransomware Shield policy in `OPS_STATE`.
    UpsertShieldPolicy {
        expected_policy_revision: u64,
        policy: Box<ShieldPolicy>,
        audit: Box<AuditInput>,
    },
    /// Seal a fail-closed immutable WORM snapshot lock (`\x82worm_lock/<lock_id>`) in `OPS_STATE`.
    SealWormSnapshot {
        lock: Box<WormLockRecord>,
        audit: Box<AuditInput>,
    },
    /// Delete/expire an immutable WORM snapshot lock ONLY when `now_ms >= retain_until_ms`.
    DeleteWormSnapshot {
        lock_id: String,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Record an audited human-approved restoration from a verified WORM snapshot lock.
    RestoreWormSnapshot(Box<RestoreWormSnapshotCmd>),
    /// Quarantine an offending principal (`\x82quarantine/<principal_id>`) in `OPS_STATE`.
    QuarantinePrincipal {
        record: Box<QuarantinedPrincipal>,
        audit: Box<AuditInput>,
    },
    /// Release a quarantined principal from `\x82quarantine/<principal_id>` in `OPS_STATE`.
    UnquarantinePrincipal {
        principal_id: String,
        now_ms: u64,
        audit: Box<AuditInput>,
    },
    /// Persist per-node scrub IOPS limit in `OPS_STATE` with BLAKE3 audit trail.
    SetScrubIops {
        config: ScrubIopsLimitRecord,
        audit: Box<AuditInput>,
    },
    /// Persist rebalance throttle bandwidth limit in `OPS_STATE` with BLAKE3 audit trail.
    SetRebalanceThrottle {
        config: RebalanceThrottleRecord,
        audit: Box<AuditInput>,
    },
}
