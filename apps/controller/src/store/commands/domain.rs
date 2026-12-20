//! Single typed declaration for [`ControllerCommand`], its stateless payload validation,
//! and its transactional apply dispatch, plus durable table lifecycle records.

use super::types::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, CreateGenerationTableCmd, DeduplicatedCommand,
    RaftMeta, RecordPromotionAuditCmd, RejectedKind, RenewSourceCert, RestoreGroupQuorumCmd,
    RestoreWormSnapshotCmd, RevokeCertCmd, RotateScimTokenCmd,
};
use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
    store::apply::{
        ApplyContext, ApplyResult, agents, autopilot, cluster, ops, pki, platform_ids, rag, shield,
        table_generations, tables,
    },
};
use contracts::{
    agent::NodeState,
    controller::{AdminOpKind, ErasurePolicyUpdate, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, HookDlqEntry, HookUpsertRequest},
    ops::{
        IlmPolicy, SnapshotSchedule, StorageProfileBindRequest, StorageProfileDeleteRequest,
        StorageProfileUpsertRequest, TenantQuota,
    },
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{
        PartitionDirectorySnapshot, PlatformTableIdRecord, TableId, TableSchema, TableSchemaUpdate,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

mod macros;
mod table;

use macros::define_controller_commands;
pub use table::{TableSchemaPublication, TableSplitOp, TableSplitPhase};
use table::{
    validate_directory_and_groups, validate_platform_table_id_batch, validate_split_op_ref,
    validate_table_and_directory,
};

define_controller_commands! {
    struct_variants {
        // --- PKI ---
        /// Idempotently initialize the cluster Root CA in quorum KV state.
        leaf InitCa("init_ca") {
            root: Box<CaRootRecord>,
        } => |tx, meta, _ctx| pki::apply_init_ca(tx, meta, *root),
        /// Persist a newly issued join token and append an audit entry.
        leaf IssueJoinToken("issue_join_token") {
            record: Box<JoinTokenRecord>,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| pki::apply_issue_join_token(tx, meta, *record, *audit),
        /// Revoke an existing join token by ID and append an audit entry.
        leaf RevokeJoinToken("revoke_join_token") {
            token_id: [u8; 16],
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| pki::apply_revoke_join_token(tx, meta, token_id, *audit),
        /// Atomically consume one use of a join token, advance `ca_state.next_serial`,
        /// record the issued certificate, and append an audit entry.
        leaf EnrollCert("enroll_cert") {
            token_id: [u8; 16],
            now_ms: u64,
            cert_record: Box<IssuedCertRecord>,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| pki::apply_enroll_cert(tx, meta, token_id, now_ms, *cert_record, *audit),
        /// Atomically verify optional renewing source certificate eligibility against revocation,
        /// advance `ca_state.next_serial`, record a renewed cert, and append an audit entry.
        leaf RenewCert("renew_cert") {
            cert_record: Box<IssuedCertRecord>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            source_cert: Option<Box<RenewSourceCert>>,
            audit: Box<AuditInput>,
        } validate [source_cert] => match source_cert.as_deref() {
                None => Ok(()),
                Some(src) => {
                    reject_if(src.serial == 0 || src.fingerprint == [0; 16], "renew source certificate serial and fingerprint must be nonzero")?;
                    contracts::controller::validate_node_id(&src.node_id)
                }
            };
            => |tx, meta, _ctx| pki::apply_renew_cert(tx, meta, *cert_record, source_cert.map(|s| *s), *audit),

        // --- Cluster, Agents & Autopilot ---
        /// Upsert an agent's heartbeat/topology record and bump discovery revision.
        leaf UpsertAgent("upsert_agent") {
            record: Box<contracts::controller::AgentRecord>,
        } => |tx, meta, _ctx| agents::apply_upsert_agent(tx, meta, record, false),
        /// A compatible heartbeat requests release of a fence, never an operator restriction.
        leaf ClearAgentFence("clear_agent_fence") {
            record: Box<contracts::controller::AgentRecord>,
        } => |tx, meta, _ctx| agents::apply_upsert_agent(tx, meta, record, true),
        /// Upsert a Tier 1 replica group record and bump discovery revision.
        leaf UpsertReplicaGroup("upsert_replica_group") {
            record: Box<ReplicaGroupRecord>,
        } => |tx, meta, _ctx| cluster::apply_upsert_replica_group(tx, meta, *record),
        /// Record an audited administrative action plus optional agent state / group updates.
        leaf AdminAuditAndState("admin_audit_and_state") {
            audit: Box<AuditInput>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            agent_state_update: Option<(contracts::replication::ReplicaId, NodeState)>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            group_update: Option<Box<ReplicaGroupRecord>>,
        } => |tx, meta, _ctx| autopilot::apply_admin_audit_and_state(
                tx,
                meta,
                *audit,
                agent_state_update,
                group_update.map(|g| *g),
            ),
        /// Atomically commit Tier 1 failover/recovery group metadata, agent role/state flips,
        /// and an optional immutable BLAKE3 audit entry, bumping discovery revision.
        leaf CommitFailoverUpdate("commit_failover_update") {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            group_update: Option<Box<ReplicaGroupRecord>>,
            agent_updates: Vec<AgentRoleUpdate>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } => |tx, meta, _ctx| agents::apply_commit_failover_update(
                tx,
                meta,
                group_update.map(|g| *g),
                agent_updates,
                audit.map(|a| *a),
            ),
        /// Persist or update a cluster placement and erasure policy record.
        leaf UpsertPlacementPolicy("upsert_placement_policy") {
            policy: Box<PlacementPolicyRecord>,
            audit: Box<AuditInput>,
        } validate [policy] => policy.validate();
            => |tx, meta, _ctx| autopilot::apply_upsert_placement_policy(tx, meta, *policy, *audit),
        /// Merge an erasure change into the latest placement record.
        leaf UpdateErasurePolicy("update_erasure_policy") {
            update: Box<ErasurePolicyUpdate>,
            audit: Box<AuditInput>,
        } validate [update] => update.validate();
            => |tx, meta, _ctx| autopilot::apply_update_erasure_policy(tx, meta, *update, *audit),
        /// Atomically transition one or more agents' durable `NodeState` (e.g. Active <-> Degraded/Maintenance).
        leaf SetAgentsState("set_agents_state") {
            updates: Vec<(contracts::replication::ReplicaId, NodeState)>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } => |tx, meta, _ctx| autopilot::apply_set_agents_state(tx, meta, updates, audit.map(|a| *a)),

        // --- Table Lifecycle, Generations & Splits ---
        table TablePublication("table_publication") {
            step: crate::store::publication::Step,
        } validate [step] => step.validate();
            => |tx, meta, _ctx| tables::publication::apply(tx, meta, step),
        /// Atomically create a table schema and its initial single-partition directory snapshot.
        table CreateTable("create_table") {
            schema: Box<TableSchema>,
            directory: Box<PartitionDirectorySnapshot>,
            replica_groups: Vec<ReplicaGroupRecord>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [schema, directory, replica_groups] => {
                validate_table_and_directory(schema, directory, replica_groups)
            };
            => |tx, meta, _ctx| tables::apply_create_table(
                tx,
                meta,
                *schema,
                *directory,
                replica_groups,
                audit.map(|a| *a),
            ),
        /// Stage a revision-checked mutation of a committed table descriptor for primary fan-out.
        table UpdateTableSchema("update_table_schema") {
            table_id: TableId,
            expected_schema_version: u64,
            update: TableSchemaUpdate,
        } validate [table_id, update] => {
                table_id.validate()?;
                match update {
                    TableSchemaUpdate::SetStreamSpecification(spec) => spec.validate(),
                }
            };
            => |tx, meta, _ctx| tables::schema_pub::apply_update_table_schema(
                tx,
                meta,
                table_id,
                expected_schema_version,
                &update,
            ),
        /// Atomically activate a staged [`TableSchemaPublication`] in `table_catalog` once every
        /// partition primary at `expected_directory_epoch` has applied `schema_version`.
        table CompleteTableSchemaPublication("complete_table_schema_publication") {
            table_id: TableId,
            schema_version: u64,
            expected_directory_epoch: u64,
        } validate [table_id, schema_version, expected_directory_epoch] => {
                table_id.validate()?;
                reject_if(*schema_version == 0 || *expected_directory_epoch == 0, "complete_table_schema_publication requires nonzero schema_version and directory epoch")
            };
            => |tx, meta, _ctx| tables::schema_pub::apply_complete_table_schema_publication(
                tx,
                meta,
                table_id,
                schema_version,
                expected_directory_epoch,
            ),
        /// Atomically delete a table schema and its partition directory snapshot.
        table DeleteTable("delete_table") {
            table_name: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } => |tx, meta, _ctx| tables::apply_delete_table(tx, meta, table_name, audit.map(|a| *a)),
        /// Place a newly allocated, empty platform table against committed topology.
        table CreatePlatformTable("create_platform_table") {
            record: Box<PlatformTableIdRecord>,
            expected_revision: u64,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [record] => record.validate();
            => |tx, meta, _ctx| tables::platform::create(
                tx,
                meta,
                *record,
                expected_revision,
                audit.map(|a| *a),
            ),
        /// Bind platform-managed table names to catalog-allocated or adopted `TableId`s (#889).
        table ReservePlatformTableIds("reserve_platform_table_ids") {
            records: Vec<PlatformTableIdRecord>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [records] => validate_platform_table_id_batch(records);
            => |tx, meta, _ctx| platform_ids::apply_reserve_platform_table_ids(
                tx,
                meta,
                records,
                audit.map(|a| *a),
            ),
        /// Atomically CAS-swap `table_name: expected_old_table_id -> new_table_id` in `TABLE_CATALOG_TABLE`.
        table SwapTableGeneration("swap_table_generation") {
            table_name: String,
            expected_old_table_id: TableId,
            new_table_id: TableId,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [table_name, expected_old_table_id, new_table_id] => {
                contracts::table::TableName::validate_str(table_name)?;
                expected_old_table_id.validate()?;
                new_table_id.validate()?;
                reject_if(expected_old_table_id == new_table_id, "swap_table_generation requires distinct old and new table_ids")
            };
            => |tx, meta, _ctx| table_generations::apply_swap_table_generation(
                tx,
                meta,
                table_name,
                expected_old_table_id,
                new_table_id,
                audit.map(|a| *a),
            ),
        /// Resolve the table id only from the policy row in the applying transaction.
        table DropBoundRagGeneration("drop_bound_rag_generation") {
            policy_id: String,
            generation: u64,
            audit: Box<AuditInput>,
        } validate [policy_id] => contracts::auto_rag::validate_policy_id(policy_id);
            => |tx, meta, _ctx| rag::drop_bound(tx, meta, policy_id, generation, *audit),
        /// Drop a hidden generation outside the policy-owned namespace.
        table DropGenerationTable("drop_generation_table") {
            table_id: TableId,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [table_id] => table_id.validate();
            => |tx, meta, _ctx| table_generations::apply_drop_generation_table(
                tx,
                meta,
                table_id,
                audit.map(|a| *a),
            ),
        /// Persist a durable online partition split operation in Raft before issuing fencing RPCs.
        table BeginTableSplit("begin_table_split") {
            op: Box<TableSplitOp>,
        } validate [op] => op.validate();
            => |tx, meta, _ctx| tables::split::apply_begin_table_split(tx, meta, *op),
        /// Persist catch-up completion before retiring the replicated target import.
        table SealTableSplit("seal_table_split") {
            table_id: TableId,
            op_id: u64,
            groups: Box<[ReplicaGroupRecord; 2]>,
        } validate [table_id, op_id] => validate_split_op_ref(table_id, *op_id);
            => |tx, meta, _ctx| tables::split::apply_split_transition(
                tx,
                meta,
                table_id,
                op_id,
                Some(*groups),
            ),
        /// Atomically abort a non-committed split operation in Raft before conditionally unfencing source.
        table AbortTableSplit("abort_table_split") {
            table_id: TableId,
            op_id: u64,
        } validate [table_id, op_id] => validate_split_op_ref(table_id, *op_id);
            => |tx, meta, _ctx| tables::split::apply_split_transition(tx, meta, table_id, op_id, None),
        /// Remove a completed or aborted split operation record after cleanup finishes.
        table CompleteTableSplit("complete_table_split") {
            table_id: TableId,
            op_id: u64,
        } validate [table_id, op_id] => validate_split_op_ref(table_id, *op_id);
            => |tx, meta, _ctx| tables::split::apply_complete_table_split(tx, meta, table_id, op_id),
        /// Atomically flip a table's partition directory epoch (e.g., after online partition split).
        table FlipPartitionDirectory("flip_partition_directory") {
            table_id: TableId,
            expected_epoch: u64,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            op_id: Option<std::num::NonZeroU64>,
            directory: Box<PartitionDirectorySnapshot>,
            replica_groups: Box<[ReplicaGroupRecord]>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            audit: Option<Box<AuditInput>>,
        } validate [table_id, directory, replica_groups] => {
                table_id.validate()?;
                validate_directory_and_groups(*table_id, directory, replica_groups, "target table_id")
            };
            => |tx, meta, _ctx| tables::split::apply_flip_partition_directory(
                tx,
                meta,
                tables::split::FlipPartitionDirectory {
                    table_id,
                    expected_epoch,
                    op_id: op_id.map(std::num::NonZeroU64::get),
                    directory: *directory,
                    replica_groups: replica_groups.into_vec(),
                    audit: audit.map(|a| *a),
                },
            ),

        // --- Events, Hooks & Ops ---
        /// Append a CloudEvent to the persisted transactional outbox (`OUTBOX_EVENTS`).
        leaf RecordOutboxEvent("record_outbox_event") {
            event: Box<CloudEvent>,
            created_at_ms: u64,
        } validate [event] => event.validate();
            => |tx, meta, _ctx| ops::runtime::apply_record_outbox_event(tx, meta, *event, created_at_ms),
        /// Retain one bounded batch across outbox rollover until cursor commit.
        leaf PinHookBatch("pin_hook_batch") {
            first: u64,
        } => |tx, meta, ctx| ops::progress::pin(tx, meta, first, ctx),
        /// Monotonically advance the persisted webhook outbox dispatch cursor (`RAFT_META`).
        leaf SetOutboxDispatchCursor("set_outbox_dispatch_cursor") {
            seq: u64,
        } => |tx, meta, ctx| ops::progress::advance(tx, meta, seq, ctx),
        /// Persist or update a webhook configuration (`HOOK_CONFIGS`) with audit trail.
        // Hook patches require the current registration; apply validates the resolved config.
        leaf UpsertHook("upsert_hook") {
            hook: Box<HookUpsertRequest>,
            audit: Box<AuditInput>,
        } => |tx, meta, ctx| ops::catalog::apply_upsert_hook(tx, meta, *hook, *audit, ctx),
        /// Delete a webhook configuration (`HOOK_CONFIGS`) with audit trail.
        leaf DeleteHook("delete_hook") {
            hook_id: String,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| ops::catalog::apply_delete_hook(tx, meta, hook_id, *audit),
        /// Record terminal progress atomically with any dead letter.
        leaf CompleteHookTarget("complete_hook_target") {
            target: Box<crate::store::HookTarget>,
            entry: Option<Box<HookDlqEntry<crate::store::PinnedEvent>>>,
        } => |tx, meta, ctx| ops::progress::complete(tx, meta, *target, entry, ctx),
        /// Persist a dead-letter queue entry (`HOOK_DLQ`) after failed hook delivery.
        leaf UpsertHookDlq("upsert_hook_dlq") {
            entry: Box<HookDlqEntry>,
        } => |tx, meta, ctx| ops::catalog::apply_upsert_hook_dlq(ctx, tx, meta, *entry),
        /// Remove a dead-letter queue entry (`HOOK_DLQ`) after successful replay.
        leaf RemoveHookDlq("remove_hook_dlq") {
            entry_id: String,
        } => |tx, meta, ctx| ops::catalog::apply_remove_hook_dlq(ctx, tx, meta, entry_id),
        /// Persist or update a tenant quota (`TENANT_QUOTAS`).
        leaf UpsertTenantQuota("upsert_tenant_quota") {
            quota: Box<TenantQuota>,
            audit: Box<AuditInput>,
        } validate [quota] => quota.validate();
            => |tx, meta, _ctx| ops::catalog::apply_upsert_tenant_quota(tx, meta, *quota, *audit),
        /// Persist or update an ILM lifecycle policy (`ILM_POLICIES`).
        leaf UpsertIlmPolicy("upsert_ilm_policy") {
            policy: Box<IlmPolicy>,
            audit: Box<AuditInput>,
        } validate [policy] => policy.validate();
            => |tx, meta, _ctx| ops::catalog::apply_upsert_ilm_policy(tx, meta, *policy, *audit),
        /// Persist or update a revisioned storage profile (`STORAGE_PROFILES`).
        leaf UpsertStorageProfile("upsert_storage_profile") {
            req: Box<StorageProfileUpsertRequest>,
            audit: Box<AuditInput>,
        } validate [req] => req.validate();
            => |tx, meta, _ctx| ops::storage_profiles::apply_upsert_storage_profile(tx, meta, *req, *audit),
        /// Delete an unreferenced storage profile (`STORAGE_PROFILES`).
        leaf DeleteStorageProfile("delete_storage_profile") {
            req: Box<StorageProfileDeleteRequest>,
            audit: Box<AuditInput>,
        } validate [req] => req.validate();
            => |tx, meta, _ctx| ops::storage_profiles::apply_delete_storage_profile(tx, meta, *req, *audit),
        /// Bind a verified bucket incarnation to a revisioned storage profile (`BUCKET_PROFILE_BINDINGS`).
        leaf BindBucketProfile("bind_bucket_profile") {
            req: Box<StorageProfileBindRequest>,
            audit: Box<AuditInput>,
        } validate [req] => req.validate();
            => |tx, meta, _ctx| ops::storage_profiles::apply_bind_bucket_profile(tx, meta, *req, *audit),
        /// Persist or update a snapshot backup schedule (`SNAPSHOT_SCHEDULES`).
        leaf UpsertSnapshotSchedule("upsert_snapshot_schedule") {
            schedule: Box<SnapshotSchedule>,
            audit: Box<AuditInput>,
        } validate [schedule] => schedule.validate();
            => |tx, meta, _ctx| ops::catalog::apply_upsert_snapshot_schedule(tx, meta, *schedule, *audit),
        /// Update cluster-wide mixed-version protocol feature gate (`OPS_STATE`) and emit outbox event.
        leaf UpdateFeatureGate("update_feature_gate") {
            gate: Box<contracts::ops::ClusterFeatureGate>,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| ops::topology::apply_update_feature_gate(tx, meta, *gate, *audit),
        /// Persist or update live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings (`OPS_STATE`).
        leaf UpsertExternalAuth("upsert_external_auth") {
            config: Box<contracts::ops::ControllerExternalAuthUpsertReq>,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| ops::topology::apply_upsert_external_auth(tx, meta, *config, *audit),
        /// Persist per-node scrub IOPS limit in `OPS_STATE` with BLAKE3 audit trail.
        leaf SetScrubIops("set_scrub_iops") {
            config: ScrubIopsLimitRecord,
            audit: Box<AuditInput>,
        } validate [config] => {
                (AdminOpKind::AdjustScrubIops {
                    target_node_id: config.target_node_id.clone(),
                    iops_limit: config.iops_limit,
                })
                .validate()
            };
            => |tx, meta, _ctx| ops::runtime::apply_set_scrub_iops(tx, meta, config, *audit),
        /// Persist rebalance throttle bandwidth limit in `OPS_STATE` with BLAKE3 audit trail.
        leaf SetRebalanceThrottle("set_rebalance_throttle") {
            config: RebalanceThrottleRecord,
            audit: Box<AuditInput>,
        } validate [config] => {
                (AdminOpKind::SetRebalanceThrottle {
                    target: config.target.clone(),
                    mbps: config.mbps,
                })
                .validate()
            };
            => |tx, meta, _ctx| ops::runtime::apply_set_rebalance_throttle(tx, meta, config, *audit),

        // --- Ransomware Shield & WORM Locks ---
        /// Persist or update the cluster Ransomware Shield policy in `OPS_STATE`.
        leaf UpsertShieldPolicy("upsert_shield_policy") {
            expected_policy_revision: u64,
            policy: Box<ShieldPolicy>,
            audit: Box<AuditInput>,
        } validate [policy] => policy.validate();
            => |tx, meta, _ctx| shield::apply_upsert_shield_policy(
                tx,
                meta,
                expected_policy_revision,
                *policy,
                *audit,
            ),
        /// Seal a fail-closed immutable WORM snapshot lock (`\x82worm_lock/<lock_id>`) in `OPS_STATE`.
        leaf SealWormSnapshot("seal_worm_snapshot") {
            lock: Box<WormLockRecord>,
            audit: Box<AuditInput>,
        } validate [lock] => lock.validate();
            => |tx, meta, _ctx| shield::apply_seal_worm_snapshot(tx, meta, *lock, *audit),
        /// Delete/expire an immutable WORM snapshot lock ONLY when `now_ms >= retain_until_ms`.
        leaf DeleteWormSnapshot("delete_worm_snapshot") {
            lock_id: String,
            now_ms: u64,
            audit: Box<AuditInput>,
        } => |tx, meta, _ctx| shield::apply_delete_worm_snapshot(tx, meta, lock_id, now_ms, *audit),
        /// Quarantine an offending principal (`\x82quarantine/<principal_id>`) in `OPS_STATE`.
        leaf QuarantinePrincipal("quarantine_principal") {
            record: Box<QuarantinedPrincipal>,
            audit: Box<AuditInput>,
        } validate [record] => record.validate();
            => |tx, meta, _ctx| shield::apply_quarantine_principal(tx, meta, *record, *audit),
        /// Release a quarantined principal from `\x82quarantine/<principal_id>` in `OPS_STATE`.
        leaf UnquarantinePrincipal("unquarantine_principal") {
            principal_id: String,
            now_ms: u64,
            audit: Box<AuditInput>,
        } validate [principal_id] => reject_if(principal_id.trim().is_empty(), "principal_id must be non-empty");
            => |tx, meta, _ctx| shield::apply_unquarantine_principal(tx, meta, principal_id, now_ms, *audit),
    }
    tuple_variants {
        /// Irreversibly revoke an issued peer certificate matching the active CA and persisted
        /// issuance record, committing the state transition and audit entry atomically.
        leaf RevokeCert("revoke_cert")(Box<RevokeCertCmd>) validate [cmd] => {
                reject_if(cmd.issuer_ca_sha256_pin == [0; 32], "issuer CA SHA-256 pin must be nonzero")?;
                reject_if(cmd.serial == 0, "certificate serial must be nonzero")?;
                reject_if(cmd.fingerprint == [0; 16], "certificate fingerprint must be nonzero")?;
                contracts::controller::validate_node_id(&cmd.node_id)
            };
            => |tx, meta, _ctx, cmd| pki::apply_revoke_cert(tx, meta, *cmd),
        /// Conditionally clear `sub_quorum_fail_closed` on a Tier 1 replica group when its
        /// persisted `(term, leader_replica, members)` still match the observed snapshot.
        leaf RestoreGroupQuorum("restore_group_quorum")(Box<RestoreGroupQuorumCmd>) validate [cmd] => validate_restore_group_quorum(cmd);
            => |tx, meta, _ctx, cmd| agents::apply_restore_group_quorum(tx, meta, *cmd),
        /// Create a hidden generation or provision the initial active generation of a policy.
        table CreateGenerationTable("create_generation_table")(Box<CreateGenerationTableCmd>) validate [cmd] => {
                cmd.generation.validate()?;
                validate_table_and_directory(&cmd.schema, &cmd.directory, &cmd.replica_groups)
            };
            => |tx, meta, _ctx, cmd| rag::create(tx, meta, *cmd),
        /// 1-commit ClusterMap Epoch advancement (`E -> E+1`, `min_term = E+1`) fencing failed nodes
        /// and updating affected replica groups for parallel RPO=0 agent self-promotion.
        leaf AdvanceClusterEpoch("advance_cluster_epoch")(Box<AdvanceClusterEpochCmd>) => |tx, meta, _ctx, cmd| autopilot::apply_advance_cluster_epoch(
                tx,
                meta,
                cmd.failed_agents,
                cmd.reason,
                cmd.now_ms,
                cmd.audit,
            ),
        /// Record async batch RPO=0 quorum promotion results from surviving agents after epoch advance.
        leaf RecordPromotionAudit("record_promotion_audit")(Box<RecordPromotionAuditCmd>) => |tx, meta, _ctx, cmd| autopilot::apply_record_promotion_audit(
                tx,
                meta,
                cmd.epoch,
                cmd.promotions,
                cmd.reported_at_ms,
                cmd.audit,
            ),
        /// Persist rotated hashed SCIM 2.0 bearer token (`OPS_STATE`) with masked preview and audit trail.
        leaf RotateScimToken("rotate_scim_token")(Box<RotateScimTokenCmd>) => |tx, meta, _ctx, cmd| ops::topology::apply_rotate_scim_token(tx, meta, *cmd),
        /// Record an audited human-approved restoration from a verified WORM snapshot lock.
        leaf RestoreWormSnapshot("restore_worm_snapshot")(Box<RestoreWormSnapshotCmd>) validate [cmd] => reject_if(cmd.target_scope.trim().is_empty() || cmd.reason.trim().is_empty(), "restore target_scope and reason must be non-empty");
            => |tx, meta, _ctx, cmd| shield::apply_restore_worm_snapshot(tx, meta, *cmd),
    }
}

fn reject_if(cond: bool, msg: &'static str) -> Result<()> {
    if cond {
        Err(Error::InvalidArgument(msg.into()))
    } else {
        Ok(())
    }
}

fn map_invalid_arg(err: impl fmt::Display) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, err.to_string())
}

fn validate_deduplicated(
    inner: &DeduplicatedCommand,
) -> std::result::Result<(), (RejectedKind, String)> {
    contracts::controller::validate_request_id(&inner.request_id).map_err(map_invalid_arg)?;
    if matches!(inner.command, ControllerCommand::Deduplicated(_)) {
        return Err((
            RejectedKind::InvalidArgument,
            "nested deduplicated command is disallowed".into(),
        ));
    }
    if inner
        .reply_json
        .as_ref()
        .is_some_and(|reply| reply.len() > 64 * 1024)
    {
        return Err((
            RejectedKind::InvalidArgument,
            "cached reply_json exceeds 64 KiB bound".into(),
        ));
    }
    inner.command.validate_payload()
}

fn validate_restore_group_quorum(cmd: &RestoreGroupQuorumCmd) -> Result<()> {
    cmd.group_id.validate()?;
    cmd.expected_leader.validate()?;
    cmd.expected_term.validate()?;
    reject_if(
        cmd.expected_members.is_empty()
            || cmd.expected_members.len() > contracts::replication::MAX_REPLICAS_PER_GROUP,
        "restore_group_quorum expected_members count out of bounds",
    )?;
    let mut seen = std::collections::HashSet::with_capacity(cmd.expected_members.len());
    for member in &cmd.expected_members {
        member.validate()?;
        reject_if(
            !seen.insert(*member),
            "restore_group_quorum expected_members contains duplicate replica_id",
        )?;
    }
    reject_if(
        !seen.contains(&cmd.expected_leader),
        "restore_group_quorum expected_leader must be listed in expected_members",
    )
}
