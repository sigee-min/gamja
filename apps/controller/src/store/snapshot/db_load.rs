use super::{
    CatalogSnapshot, ControllerReadSnapshot, EphemeralDeltaRing, OpsSnapshot, PartitionDirectory,
    PersistentMap, PlatformTableIds, SecuritySnapshot, TableCatalog, TopologySnapshot,
    default_cluster_feature_gate,
};
use crate::{
    ca::JoinTokenRecord,
    store::{
        AGENTS_TABLE, BUCKET_PROFILE_BINDINGS_TABLE, CA_ROOT_KEY, CA_STATE_TABLE,
        EXTERNAL_AUTH_CODEC, FEATURE_GATE_CODEC, HOOK_BATCH, HOOK_CONFIGS_TABLE, HOOK_DLQ_TABLE,
        HOOK_OUTCOMES, ILM_POLICIES_TABLE, ISSUED_CERTS_TABLE, JOIN_TOKENS_TABLE,
        MAX_OUTBOX_EVENTS, OPS_EXTERNAL_AUTH_KEY, OPS_FEATURE_GATE_KEY, OPS_STATE,
        OUTBOX_EVENTS_TABLE, PARTITION_DIRECTORIES_TABLE, PLACEMENT_POLICIES_TABLE,
        PLATFORM_TABLE_IDS_TABLE, QUARANTINE_CODEC, REBALANCE_THROTTLE_CODEC, REPLICA_GROUPS_TABLE,
        SCRUB_IOPS_CODEC, SHIELD_ALERTS_TOTAL_CODEC, SHIELD_POLICY_CODEC, SNAPSHOT_SCHEDULES_TABLE,
        STORAGE_PROFILES_TABLE, TABLE_CATALOG_TABLE, TABLE_GENERATIONS_TABLE,
        TABLE_SCHEMA_PUBLICATIONS_TABLE, TABLE_SPLIT_OPS_TABLE, TENANT_QUOTAS_TABLE,
        WORM_LOCK_CODEC,
        apply::{
            ops::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX},
            shield::{
                OPS_QUARANTINE_PREFIX, OPS_SHIELD_ALERTS_TOTAL_KEY, OPS_SHIELD_POLICY_KEY,
                OPS_WORM_LOCK_PREFIX,
            },
        },
        commands::RaftMeta,
        replication::log_last_cursor,
    },
};
use contracts::{
    controller::{AgentRecord, PlacementPolicyRecord, ReplicaGroupRecord},
    events::HookDlqEntry,
    ops::{
        BucketProfileBinding, ClusterFeatureGate, IlmPolicy, SnapshotSchedule, StorageProfile,
        TenantQuota,
    },
    table::{TableId, TableIdCatalog},
};
use model::Result;
use replication::CatchupLog;
use std::sync::Arc;
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};
use volume::kv::{Database, ReadTransaction};

struct OpsStateEntries {
    scrub_iops_limits: PersistentMap<Arc<str>, Arc<ScrubIopsLimitRecord>>,
    rebalance_throttles: PersistentMap<Arc<str>, Arc<RebalanceThrottleRecord>>,
}

struct LoadedOpsState {
    feature_gate: ClusterFeatureGate,
    entries: OpsStateEntries,
    security: SecuritySnapshot,
}

pub(in crate::store) fn build_snapshot_from_db(
    db: &Database,
    meta: &RaftMeta,
    log: &CatchupLog,
) -> Result<ControllerReadSnapshot> {
    let tx = db.begin_read()?;
    let ops_state = load_ops_state(&tx)?;
    let mut topology = load_topology_snapshot(&tx, meta, log, ops_state.feature_gate)?;
    let catalog = load_catalog_snapshot(&tx)?;
    topology.meta.next_table_id = seed_table_id_watermark(meta.next_table_id, &catalog);
    let ops = load_ops_snapshot(&tx, ops_state.entries)?;

    Ok(ControllerReadSnapshot {
        topology,
        catalog,
        ops,
        security: ops_state.security,
    })
}

/// Seeds the `TableId` watermark above every id the store already holds: user tables, partition
/// directories (including ones whose table record is gone) and platform bindings (#889).
pub(in crate::store) fn seed_table_id_watermark(watermark: u64, catalog: &CatalogSnapshot) -> u64 {
    let last = |id: Option<TableId>| id.into_iter();
    TableIdCatalog::seed_watermark(
        watermark,
        last(
            catalog
                .table_catalog
                .table_ids
                .last_key_value()
                .map(|(id, _)| *id),
        )
        .chain(last(
            catalog
                .partition_directory
                .partitions
                .last_key_value()
                .map(|(id, _)| *id),
        ))
        .chain(last(
            catalog
                .platform_table_ids
                .by_id
                .last_key_value()
                .map(|(id, _)| *id),
        )),
    )
}

fn load_topology_snapshot(
    tx: &ReadTransaction,
    meta: &RaftMeta,
    log: &CatchupLog,
    feature_gate: ClusterFeatureGate,
) -> Result<TopologySnapshot> {
    let ca_root = CA_STATE_TABLE.get_read(tx, CA_ROOT_KEY)?.map(Arc::new);
    let join_tokens =
        JOIN_TOKENS_TABLE.load_persistent_map(tx, |rec: &JoinTokenRecord| rec.summary.token_id)?;
    let agents_by_replica =
        AGENTS_TABLE.load_persistent_map(tx, |rec: &AgentRecord| rec.replica_id)?;
    let replica_groups =
        REPLICA_GROUPS_TABLE.load_persistent_map(tx, |rec: &ReplicaGroupRecord| rec.group_id)?;

    let mut issued_certs_count = 0usize;
    let mut autopilot_certs = PersistentMap::new();
    for cert in ISSUED_CERTS_TABLE.scan_read(tx)? {
        issued_certs_count += 1;
        if cert.role == contracts::controller::PeerRole::Autopilot {
            autopilot_certs.insert(
                cert.fingerprint,
                Arc::new(super::RegisteredAutopilotCert::from(&cert)),
            );
        }
    }

    let placement_policies = PLACEMENT_POLICIES_TABLE
        .load_arc_map(tx, |p: &PlacementPolicyRecord| p.policy_id.as_str())?;

    let mut topology = TopologySnapshot {
        meta: meta.clone(),
        last_cursor: log_last_cursor(log, meta.applied_order, meta.applied_term),
        earliest_order: log.earliest_retained_order(),
        ca_root,
        join_tokens,
        join_token_summaries: PersistentMap::new(),
        agents_by_replica,
        agents_by_node: PersistentMap::new(),
        agents_sorted: PersistentMap::new(),
        replica_groups,
        placement_policies,
        issued_certs_count,
        autopilot_certs,
        feature_gate: Arc::new(feature_gate),
        delta_ring: EphemeralDeltaRing::default(),
    };
    topology.rebuild_join_token_summaries();
    topology.rebuild_agent_projections();
    Ok(topology)
}

fn load_catalog_snapshot(tx: &ReadTransaction) -> Result<CatalogSnapshot> {
    let mut table_catalog = TableCatalog::default();
    for schema in TABLE_CATALOG_TABLE.scan_read(tx)? {
        let name: Arc<str> = Arc::from(schema.name.as_str());
        table_catalog.table_ids.insert(schema.id, Arc::clone(&name));
        table_catalog.tables.insert(name, Arc::new(schema));
    }
    for row in crate::store::RAG_BINDINGS.scan_read(tx)? {
        table_catalog.insert_binding(row);
    }
    for gen_table in TABLE_GENERATIONS_TABLE.scan_read(tx)? {
        table_catalog
            .generation_tables
            .insert(gen_table.schema.id, Arc::new(gen_table));
    }

    let mut partition_directory = PartitionDirectory::default();
    for dir in PARTITION_DIRECTORIES_TABLE.scan_read(tx)? {
        partition_directory
            .partitions
            .insert(dir.table_id, Arc::new(dir));
    }

    let mut split_ops = PersistentMap::new();
    for op in TABLE_SPLIT_OPS_TABLE.scan_read(tx)? {
        split_ops.insert(op.table_id, Arc::new(op));
    }

    let mut schema_publications = PersistentMap::new();
    for pub_rec in TABLE_SCHEMA_PUBLICATIONS_TABLE.scan_read(tx)? {
        schema_publications.insert(pub_rec.table_id, Arc::new(pub_rec));
    }

    let mut platform_table_ids = PlatformTableIds::default();
    for record in PLATFORM_TABLE_IDS_TABLE.scan_read(tx)? {
        platform_table_ids.insert(record);
    }

    let mut pending_ddl = PersistentMap::new();
    let mut ddl_names = PersistentMap::new();
    for work in crate::store::publication::PENDING.scan_read(tx)? {
        work.image.validate()?;
        let s = &work.image.plan.schema;
        ddl_names.insert(Arc::from(s.name.as_str()), s.id);
        pending_ddl.insert(s.id, Arc::new(work));
    }
    Ok(CatalogSnapshot {
        pending_ddl,
        ddl_names,
        table_catalog: Arc::new(table_catalog),
        partition_directory: Arc::new(partition_directory),
        split_ops,
        schema_publications,
        platform_table_ids: Arc::new(platform_table_ids),
    })
}

fn load_ops_snapshot(tx: &ReadTransaction, entries: OpsStateEntries) -> Result<OpsSnapshot> {
    let mut outbox = PersistentMap::new();
    for rec in OUTBOX_EVENTS_TABLE.scan_read(tx)? {
        let seq = rec.seq;
        outbox.insert(seq, Arc::new(rec));
        while outbox.len() > MAX_OUTBOX_EVENTS {
            outbox.pop_first();
        }
    }

    let hooks = HOOK_CONFIGS_TABLE.load_arc_map(tx, |h| h.hook.id.as_str())?;
    let mut hook_batch = PersistentMap::new();
    for row in tx.open_table(HOOK_BATCH.def())?.iter()? {
        let (key, value) = row?;
        let rec = HOOK_BATCH.codec().decode(value.value())?;
        if rec.seq.to_be_bytes() != key.value() {
            return Err(model::Error::Corruption("invalid hook batch key".into()));
        }
        hook_batch.insert(rec.seq, Arc::new(rec));
    }
    let mut hook_outcomes = PersistentMap::new();
    for row in tx.open_table(HOOK_OUTCOMES.def())?.iter()? {
        let (key, value) = row?;
        let target = HOOK_OUTCOMES.codec().decode(value.value())?;
        if target.key() != key.value() {
            return Err(model::Error::Corruption("invalid hook outcome key".into()));
        }
        hook_outcomes.insert(target, ());
    }
    let mut hook_dlq = PersistentMap::<Arc<str>, _>::new();
    let mut dlq_bytes = 0;
    for row in tx.open_table(HOOK_DLQ_TABLE.def())?.iter()? {
        let (k, v) = row?;
        dlq_bytes += k.value().len() + v.value().len();
        let entry: HookDlqEntry<contracts::events::HookEventSummary> =
            serde_json::from_slice(v.value())
                .map_err(|_| model::Error::Corruption("corrupt hook_dlq record".into()))?;
        if k.value() != entry.entry_id.as_bytes() {
            return Err(model::Error::Corruption("invalid dead letter key".into()));
        }
        hook_dlq.insert(
            Arc::from(entry.entry_id.as_str()),
            super::ops::summary(entry),
        );
    }

    let quotas = TENANT_QUOTAS_TABLE.load_arc_map(tx, |q: &TenantQuota| q.tenant_id.as_str())?;
    let ilm_policies = ILM_POLICIES_TABLE.load_arc_map(tx, |p: &IlmPolicy| p.policy_id.as_str())?;
    let storage_profiles =
        STORAGE_PROFILES_TABLE.load_arc_map(tx, |p: &StorageProfile| p.profile_id.as_str())?;
    let bucket_profile_bindings = BUCKET_PROFILE_BINDINGS_TABLE
        .load_arc_map(tx, |b: &BucketProfileBinding| b.bucket_incarnation.as_str())?;
    let snapshot_schedules =
        SNAPSHOT_SCHEDULES_TABLE.load_arc_map(tx, |s: &SnapshotSchedule| s.schedule_id.as_str())?;

    Ok(OpsSnapshot {
        outbox,
        enabled_hooks: hooks.values().filter(|h| h.hook.enabled).count(),
        hooks,
        hook_batch,
        hook_outcomes,
        dlq_order: hook_dlq
            .iter()
            .map(|(id, e)| (Arc::from(format!("{}/{id}", e.hook_id)), id.clone()))
            .collect(),
        hook_dlq,
        dlq_bytes,
        quotas,
        ilm_policies,
        storage_profiles,
        bucket_profile_bindings,
        snapshot_schedules,
        scrub_iops_limits: entries.scrub_iops_limits,
        rebalance_throttles: entries.rebalance_throttles,
    })
}

fn load_ops_state(tx: &ReadTransaction) -> Result<LoadedOpsState> {
    let ops_tbl = tx.open_table(OPS_STATE)?;
    let feature_gate = FEATURE_GATE_CODEC
        .get_from_read(&ops_tbl, OPS_FEATURE_GATE_KEY)?
        .unwrap_or_else(default_cluster_feature_gate);
    let external_auth = EXTERNAL_AUTH_CODEC
        .get_from_read(&ops_tbl, OPS_EXTERNAL_AUTH_KEY)?
        .unwrap_or_default();
    let shield_policy = SHIELD_POLICY_CODEC
        .get_from_read(&ops_tbl, OPS_SHIELD_POLICY_KEY)?
        .unwrap_or_default();
    let shield_suspected_alerts_total = SHIELD_ALERTS_TOTAL_CODEC
        .get_from_read(&ops_tbl, OPS_SHIELD_ALERTS_TOTAL_KEY)?
        .unwrap_or(0);

    let mut worm_locks = PersistentMap::new();
    let mut quarantined_principals = PersistentMap::new();
    let mut scrub_iops_limits = PersistentMap::new();
    let mut rebalance_throttles = PersistentMap::new();

    for row in ops_tbl.iter()? {
        let (k, v) = row?;
        let key_bytes = k.value();
        let val_bytes = v.value();
        if key_bytes.starts_with(OPS_WORM_LOCK_PREFIX) {
            WORM_LOCK_CODEC
                .insert_arc_entry(&mut worm_locks, val_bytes, |rec| rec.lock_id.clone())?;
        } else if key_bytes.starts_with(OPS_QUARANTINE_PREFIX) {
            QUARANTINE_CODEC.insert_arc_entry(&mut quarantined_principals, val_bytes, |rec| {
                rec.target.principal_id.clone()
            })?;
        } else if key_bytes.starts_with(OPS_SCRUB_IOPS_PREFIX) {
            SCRUB_IOPS_CODEC.insert_arc_entry(&mut scrub_iops_limits, val_bytes, |rec| {
                rec.target_node_id.clone()
            })?;
        } else if key_bytes.starts_with(OPS_REBALANCE_THROTTLE_PREFIX) {
            REBALANCE_THROTTLE_CODEC.insert_arc_entry(
                &mut rebalance_throttles,
                val_bytes,
                |rec| rec.target.clone(),
            )?;
        }
    }

    Ok(LoadedOpsState {
        feature_gate,
        entries: OpsStateEntries {
            scrub_iops_limits,
            rebalance_throttles,
        },
        security: SecuritySnapshot {
            external_auth: Arc::new(external_auth),
            shield_policy: Arc::new(shield_policy),
            worm_locks,
            quarantined_principals,
            shield_suspected_alerts_total,
        },
    })
}
