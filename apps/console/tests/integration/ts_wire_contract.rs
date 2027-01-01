#![forbid(unsafe_code)]
//! Zero-dependency Rust↔TypeScript wire-contract parity proof.
//!
//! Serializes canonical representative Console API DTOs through their real `serde_json`
//! serializers into a deterministic fixture checked into
//! `crates/dashboard/web/src/__tests__/rust_wire_contracts.json`.
//!
//! TypeScript then statically asserts `satisfies` assignability and runtime invariants
//! against `crates/dashboard/web/src/lib/types/*` in `rustWireContracts.test.ts`.
//!
//! Run with `UPDATE_TS_CONTRACTS=1` to intentionally regenerate the fixture after
//! deliberate contract updates.

use super::common::{DirectHarness, Session, TlsClusterHarness, seeded_docs_vec_table};
use bytes::Bytes;
use contracts::{
    agent::{CapacityAnalysisDto, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, NodeState},
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply},
    branch::{
        BranchDiffEntry, BranchDiffKind, BranchId, BranchRef, BranchScope, BranchStatus, DiffKey,
        MemberService, MergeReport, MergeStrategy,
    },
    controller::{
        AdminOpReply, AuditEntry, AuditListReply, ControllerPeerStatus, JoinTokenSummary, PeerRole,
    },
    events::{
        CloudEvent, EventSeverity, HookConfig, HookDlqEntry, HookEventFilter, HookTargetPreset,
        OutboxEventRecord,
    },
    ops::{
        CapacityWaterfall, ClusterTelemetrySummary, DoctorCheckItem, DoctorCheckStatus,
        DoctorReport, ElasticMemorySummary, ExternalAuthConfig, MetricSample, MicroStoreCell,
        NodeTelemetrySnapshot, OidcExternalAuthConfig, OidcPreset, OverviewTelemetryBands,
        PreflightReport, QosPipeStats, ReadWritePoint, ReadWriteSeries, RollupWindow,
        SamlExternalAuthConfig, ScimExternalAuthConfig, WorkloadMix, WorkloadOidcIssuerConfig,
        ZeroKnobLimits,
    },
    replication::{
        AuthorityTerm, AutoSealStats, BrakeReason, ErasurePolicy, PeerStatus, ReconcileReport,
        ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus, resolve_scheme,
    },
    shield::{
        QuarantineTarget, QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply, WormLockRecord,
        WormLockTarget,
    },
    table::{
        AttributeType, AttributeValue, DistanceMetric, ExecutionPath, HybridQueryResp,
        HybridScoredItem, KeyAttribute, KeyScalar, MultiVectorIndexSpec, MultiVectorQueryResp,
        PartitionDirectoryPort, PayloadFieldType, PayloadIndexSpec, QuantizationKind,
        QueryPlanInfo, ScoredTableItem, TableId, TableKey, TableMetricsSnapshot,
        TableTelemetrySummary, VectorIndexSpec,
    },
    unified_view::{
        ProjectionId, ProjectionMode, ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use dashboard::{
    model::{
        CandidateState, Job, Memory, Notice, Performance, Runtime, Sample, Service, Snapshot,
        Volume,
    },
    usage::{StorageSpaceKind, StorageSpaceUsage, StorageUsageSummary},
};
use gamja_console::wire::{
    AgentCardView, AutoRagReplayReply, AutopilotProxy, ClusterView, ErasureSummaryReply,
    HybridSearchResp, MultiVecSearchResp, ReplicaGroupView, ReplicaMemberView,
    TableClusterTelemetry, TableMetricsView, TableOverviewView, TablePartitionView,
    TableSecondaryIndexView, TableSparseIndexView,
};
use model::{Error, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use transport::{RestoreWormReply, UnquarantineReply};

const MAX_FIXTURE_BYTES: usize = 512 * 1024;
const SAMPLE_TS_MS: u64 = 1_794_582_000_000;

#[derive(Serialize)]
struct BranchDiffReplyWire {
    source_branch: String,
    target_branch: String,
    entries: Vec<BranchDiffEntry>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct WireContractsFixture {
    cluster_view: ClusterView,
    agent_card_view: AgentCardView,
    table_overview_view: TableOverviewView,
    table_overview_view_null_metrics: TableOverviewView,
    table_telemetry_summary: TableTelemetrySummary,
    hybrid_search_request: serde_json::Value,
    hybrid_search_response: HybridSearchResp,
    multivec_search_response: MultiVecSearchResp,
    cluster_telemetry_summary: ClusterTelemetrySummary,
    autopilot_status_unconfigured: serde_json::Value,
    auto_rag_policy: AutoRagPolicy,
    auto_rag_status_reply: AutoRagStatusReply,
    auto_rag_replay_reply: AutoRagReplayReply,
    branch_ref: BranchRef,
    branch_diff_reply: BranchDiffReplyWire,
    merge_report: MergeReport,
    projection_ref_s3_ro: ProjectionRef,
    projection_ref_oci_cow: ProjectionRef,
    shield_status_reply: ShieldStatusReply,
    restore_worm_reply: RestoreWormReply,
    unquarantine_reply: UnquarantineReply,
    doctor_report: DoctorReport,
    preflight_report: PreflightReport,
    erasure_summary_reply: ErasureSummaryReply,
    zero_node_erasure: ErasureSummaryReply,
    admin_op_previews: Vec<serde_json::Value>,
    admin_op_execute_reply: AdminOpReply,
    audit_log_reply: AuditListReply,
    external_auth_config: ExternalAuthConfig,
    hook_config: HookConfig,
    hook_dlq_entry: HookDlqEntry,
    outbox_event_record: OutboxEventRecord,
    snapshot: Snapshot,
}

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/dashboard/web/src/__tests__/rust_wire_contracts.json")
}

fn sample_replica_id(byte: u8) -> Result<ReplicaId> {
    let hex = format!("{byte:02x}").repeat(16);
    ReplicaId::from_hex(&hex)
}

fn sample_group_id(byte: u8) -> Result<ReplicaGroupId> {
    let hex = format!("{byte:02x}").repeat(16);
    ReplicaGroupId::from_hex(&hex)
}

fn sample_overview_bands() -> OverviewTelemetryBands {
    let mut latency_histogram = vec![0u64; 64];
    latency_histogram[18] = 120;
    latency_histogram[20] = 480;
    latency_histogram[22] = 40;
    let point = ReadWritePoint {
        ts_ms: SAMPLE_TS_MS,
        read_bps: 128_000_000.0,
        write_bps: 64_000_000.0,
        read_iops: 4_200.0,
        write_iops: 1_850.0,
    };
    OverviewTelemetryBands {
        read_write_series: ReadWriteSeries {
            m15: vec![point],
            h1: vec![point],
            h6: vec![point],
        },
        latency_histogram,
        p50_ms: 0.75,
        p99_ms: 3.25,
        qos_pipe: QosPipeStats {
            p0: 256,
            p1: 128,
            p2: 32,
            credit_stalls: 0,
        },
        micro_stores: vec![MicroStoreCell {
            id: "node-01".to_owned(),
            latency_ms: 1.4,
            pressure_pct: 24.5,
            in_flight_maintenance: vec!["scrub".to_owned()],
            memory_lease_bytes: 512 * 1024 * 1024,
        }],
        capacity_waterfall: CapacityWaterfall {
            logical: 8_000_000_000,
            fastcdc: 6_000_000_000,
            zstd: 3_600_000_000,
            physical: 4_500_000_000,
        },
        elastic_memory: ElasticMemorySummary {
            used: 2 * 1024 * 1024 * 1024,
            budget: 8 * 1024 * 1024 * 1024,
        },
        delta_overlay_pressure_pct: 12.5,
        scrub_pct: 99.2,
        workload_mix: WorkloadMix {
            s3: 45,
            table: 30,
            csi: 15,
            oci_nfs: 10,
        },
    }
}

fn sample_table_telemetry() -> TableClusterTelemetry {
    TableTelemetrySummary {
        read_ops_total: 12_500,
        write_ops_total: 3_200,
        read_errors_total: 2,
        write_errors_total: 1,
        vector_query_errors_total: 0,
        items_total: 250_000,
        total_bytes: 1_073_741_824,
        cdc_events_pending: 14,
        partition_splits_total: 3,
        vector_queries_total: 4_800,
        vector_recall_ratio: 0.96,
        vector_oversample: 4,
        vector_nprobe: 16,
        vector_segments: 8,
        vector_segment_bytes: 268_435_456,
        vector_compacted_delta_total: 640,
        vector_hot_extent_bytes: 67_108_864,
        vector_cold_lrc_range_bytes_total: 16_777_216,
        vector_cold_lrc_segment_bytes: 201_326_592,
        vector_cold_cache_hits_total: 920,
        vector_cold_cache_misses_total: 42,
        vector_spfresh_splits_total: 5,
        vector_spfresh_merges_total: 2,
        vector_rabitq4_fastscan_queries_total: 4_100,
        ..TableTelemetrySummary::default()
    }
}

fn sample_table_overview(with_metrics: bool) -> Result<TableOverviewView> {
    Ok(TableOverviewView {
        table_id: 42,
        name: "docs_rag".to_owned(),
        partition_key: KeyAttribute {
            name: "doc_id".to_owned(),
            kind: AttributeType::String,
        },
        sort_key: Some(KeyAttribute {
            name: "chunk_seq".to_owned(),
            kind: AttributeType::Number,
        }),
        lsi_count: 1,
        gsi_count: 1,
        secondary_indexes: vec![
            TableSecondaryIndexView {
                name: "lsi_updated".to_owned(),
                kind: "LSI".to_owned(),
                partition_key: None,
                sort_key: Some(KeyAttribute {
                    name: "updated_at".to_owned(),
                    kind: AttributeType::Number,
                }),
                projection: "KEYS_ONLY".to_owned(),
            },
            TableSecondaryIndexView {
                name: "gsi_tenant".to_owned(),
                kind: "GSI".to_owned(),
                partition_key: Some(KeyAttribute {
                    name: "tenant_id".to_owned(),
                    kind: AttributeType::String,
                }),
                sort_key: None,
                projection: "ALL".to_owned(),
            },
        ],
        vector_indexes: vec![VectorIndexSpec {
            embedding: None,
            name: "rag_dense_idx".to_owned(),
            vector_attr: "embedding".to_owned(),
            dimension: 1536,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 256,
        }],
        sparse_indexes: vec![TableSparseIndexView {
            name: "rag_bm25_idx".to_owned(),
            attribute: "body".to_owned(),
            metric: "BM25".to_owned(),
            k1_millis: Some(1200),
            b_millis: Some(750),
            tokenizer: "UnicodeWordCjk2Gram".to_owned(),
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "payload_tags".to_owned(),
            attribute: "tags".to_owned(),
            field_type: PayloadFieldType::TagSet,
        }],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            embedding: None,
            name: "colbert_idx".to_owned(),
            attribute: "token_vecs".to_owned(),
            dimensions: 128,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::RaBitQ4,
        }],
        ttl_attr: Some("expires_at".to_owned()),
        ttl_enabled: true,
        read_capacity_units: 200,
        write_capacity_units: 100,
        directory_epoch: 7,
        partition_count: 1,
        partitions: vec![TablePartitionView {
            partition_id: 1,
            group_id: sample_group_id(0x11)?.to_hex(),
            epoch: 7,
            start_key_hex: "00".to_owned(),
            end_key_hex: Some("ff".to_owned()),
        }],
        metrics: TableMetricsView(with_metrics.then_some(TableMetricsSnapshot {
            table_id: TableId(42),
            item_count: 250_000,
            total_bytes: 1_073_741_824,
            read_ops_total: 12_500,
            write_ops_total: 3_200,
            vector_queries_total: 4_800,
            cdc_events_pending: 14,
            captured_at_ms: SAMPLE_TS_MS,
        })),
        created_at_ms: SAMPLE_TS_MS - 3_600_000,
    })
}

fn sample_device() -> DeviceTelemetry {
    DeviceTelemetry {
        id: 0,
        uuid: "nvme0n1-uuid-0001".to_owned(),
        path: Some("/dev/nvme0n1".to_owned()),
        error: None,
        kind: "nvme".to_owned(),
        state: "active".to_owned(),
        capacity_bytes: 1_000_000_000_000,
        observed_capacity_bytes: 1_000_000_000_000,
        committed_bytes: 250_000_000_000,
        pending_bytes: 4_194_304,
        logical_sector_bytes: 4096,
        physical_sector_bytes: 4096,
    }
}

fn sample_agent_card() -> Result<AgentCardView> {
    let group = sample_group_id(0x11)?;
    let replica = sample_replica_id(0x22)?;
    let peer = sample_replica_id(0x33)?;
    Ok(AgentCardView {
        replica_id: replica.to_hex(),
        group_id: Some(group.to_hex()),
        node_id: "node-01".to_owned(),
        pool_id: "pool-prod-01".to_owned(),
        rack: "rack-a".to_owned(),
        rpc_addr: "10.0.1.11:7000".to_owned(),
        metrics_addr: Some("10.0.1.11:9090".to_owned()),
        role: "primary".to_owned(),
        node_state: NodeState::Active,
        generation: 128,
        uptime_secs: 86_400,
        version: "0.4.0".to_owned(),
        last_heartbeat_ms: SAMPLE_TS_MS,
        snapshot_pin_ttl_secs: 1_800,
        disk: DiskGcStats {
            capacity_bytes: 1_000_000_000_000,
            committed_bytes: 250_000_000_000,
            reusable_bytes: 12_000_000_000,
            unallocated_bytes: 738_000_000_000,
            append_only: false,
            oldest_pinned_snapshot_age_secs: 120,
            pending_free_segments: 2,
            gc_runs_total: 18,
            gc_reclaimed_bytes_total: 64_000_000_000,
            gc_adaptive_threshold_percent: 25,
        },
        memory: ElasticMemoryStats {
            budget_bytes: 8_589_934_592,
            used_bytes: 2_147_483_648,
            peak_bytes: 3_221_225_472,
            cache_bytes: 1_610_612_736,
            rss_bytes: Some(2_400_000_000),
            s3_fifo_small_entries: 4_096,
            s3_fifo_main_entries: 32_768,
            s3_fifo_ghost_entries: 1_024,
            s3_fifo_hits_total: 980_000,
            s3_fifo_misses_total: 20_000,
            s3_fifo_promotions_total: 14_500,
            elastic_reclaims_total: 12,
            elastic_reclaimed_bytes_total: 268_435_456,
            memory_denials_total: 0,
        },
        replication: Some(ReplicationStatus {
            role: ReplicaRole::Primary,
            group,
            replica,
            term: AuthorityTerm(5),
            committed_order: 42_000,
            applied_order: 42_000,
            fenced: false,
            peers: vec![PeerStatus {
                replica: peer,
                node: "node-02".to_owned(),
                reachable: true,
                durable_order: 41_998,
            }],
            local_shards: 128,
            local_shard_bytes: 8_589_934_592,
            stripe_manifests: 64,
            last_reconcile: Some(ReconcileReport {
                stripes_scanned: 64,
                stripes_healthy: 63,
                stripes_degraded: 1,
                stripes_unrecoverable: 0,
                stripes_repaired: 1,
                shards_repaired: 1,
                corrupt_shards_healed: 0,
                bytes_repaired: 67_108_864,
                brake_triggered: Some(BrakeReason::ClusterUnhealthyRatioExceeded {
                    unhealthy_nodes: 2,
                    total_nodes: 3,
                    limit_bps: 3334,
                }),
            }),
            auto_seal: AutoSealStats {
                sealed_segments_total: 64,
                sealed_bytes_total: 4_294_967_296,
                skipped_insufficient_domains_total: 0,
                errors_total: 0,
                last_seal_unix_ms: SAMPLE_TS_MS - 10_000,
            },
            left_behind_shards: 12,
        }),
        devices: vec![sample_device()],
    })
}

fn sample_cluster_view() -> Result<ClusterView> {
    let group = sample_group_id(0x11)?;
    let replica = sample_replica_id(0x22)?;
    let ctrl_replica = sample_replica_id(0x01)?;
    Ok(ClusterView {
        mode: "cluster".to_owned(),
        cluster_id: "prod-seoul-01".to_owned(),
        revision: 91,
        term: 5,
        committed_order: 42_000,
        applied_order: 42_000,
        leader_addr: "10.0.0.10:7443".to_owned(),
        quorum_size: 2,
        ca_sha256_pin: "aa".repeat(32),
        active_join_tokens: 1,
        issued_certs_count: 12,
        audit_head_seq: 108,
        audit_head_hash: "bb".repeat(32),
        captured_at_ms: SAMPLE_TS_MS,
        controllers: vec![ControllerPeerStatus {
            replica_id: ctrl_replica,
            node_id: "ctrl-01".to_owned(),
            addr: "10.0.0.10:7443".to_owned(),
            is_leader: true,
            reachable: true,
            durable_order: 42_000,
        }],
        replica_groups: vec![ReplicaGroupView {
            group_id: group.to_hex(),
            leader_replica: replica.to_hex(),
            leader_node_id: Some("node-01".to_owned()),
            term: 5,
            quorum_size: 2,
            members: vec![ReplicaMemberView {
                replica_id: replica.to_hex(),
                node_id: "node-01".to_owned(),
                role: "primary".to_owned(),
                node_state: NodeState::Active,
                reachable: true,
                term: 5,
                committed_order: 42_000,
                applied_order: 42_000,
                lag: 0,
            }],
            erasure: Some("RS(2, 1)".to_owned()),
            last_promotion_ms: SAMPLE_TS_MS - 600_000,
            sub_quorum_fail_closed: false,
        }],
        join_tokens: vec![JoinTokenSummary {
            token_id: [0x0A; 16],
            role: PeerRole::Agent,
            node_hint: Some("node-04".to_owned()),
            created_by: "admin".to_owned(),
            created_at_ms: SAMPLE_TS_MS - 60_000,
            expires_at_ms: SAMPLE_TS_MS + 3_540_000,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        }],
        agents: vec![sample_agent_card()?],
        tables: vec![sample_table_overview(true)?],
        table_telemetry: Some(sample_table_telemetry()),
        telemetry_bands: sample_overview_bands(),
    })
}

fn sample_cluster_telemetry() -> Result<ClusterTelemetrySummary> {
    let mut labels = BTreeMap::new();
    labels.insert("rack".to_owned(), "rack-a".to_owned());
    let sample = MetricSample {
        name: "gamja_io_latency_ms".to_owned(),
        timestamp_ms: SAMPLE_TS_MS,
        value: 1.25,
        p50: Some(0.75),
        p95: Some(2.10),
        p99: Some(3.25),
        labels,
    };
    sample.validate()?;

    let node = NodeTelemetrySnapshot {
        node_id: "node-01".to_owned(),
        captured_at_ms: SAMPLE_TS_MS,
        window: RollupWindow::OneMin,
        cpu_usage_pct: 32.5,
        memory_used_bytes: 2_147_483_648,
        memory_total_bytes: 8_589_934_592,
        disk_used_bytes: 250_000_000_000,
        disk_total_bytes: 1_000_000_000_000,
        iops_read: 4_200,
        iops_write: 1_850,
        throughput_read_bps: 128_000_000,
        throughput_write_bps: 64_000_000,
        p99_latency_us: 3_250,
        samples: vec![sample],
    };
    node.validate()?;

    let mut summary = ClusterTelemetrySummary {
        captured_at_ms: SAMPLE_TS_MS,
        window: RollupWindow::OneMin,
        total_nodes: 3,
        healthy_nodes: 3,
        degraded_nodes: 0,
        total_capacity_bytes: 3_000_000_000_000,
        used_capacity_bytes: 750_000_000_000,
        total_iops: 6_050,
        total_bandwidth_bps: 192_000_000,
        p99_latency_us: 3_250,
        nodes: vec![node],
        ..ClusterTelemetrySummary::default()
    };
    summary.apply_overview_bands(sample_overview_bands());
    Ok(summary)
}

fn sample_auto_rag() -> Result<(AutoRagPolicy, AutoRagStatusReply, AutoRagReplayReply)> {
    let raw_policy = AutoRagPolicy {
        source_owner: None,
        binding: None,
        policy_id: "kb-docs-sync".to_owned(),
        source_bucket: "knowledge-base".to_owned(),
        prefix_filter: "guides/".to_owned(),
        target_table: "docs_rag".to_owned(),
        vector_index_name: Some("rag_dense_idx".to_owned()),
        sparse_index_name: Some("rag_bm25_idx".to_owned()),
        chunk_tokens: 512,
        chunk_overlap: 64,
        sparse_bm25: true,
        provider_dims: Some(1536),
        provider_id: Some("offline".into()),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        max_object_bytes: 16 * 1024 * 1024,
        enabled: true,
        created_at_ms: SAMPLE_TS_MS - 3_600_000,
        updated_at_ms: SAMPLE_TS_MS,
    };
    raw_policy.validate()?;
    let status = AutoRagStatusReply {
        policy: raw_policy.clone(),
        stats: AutoRagStats {
            policy_id: "kb-docs-sync".to_owned(),
            indexed_objects: 120,
            indexed_chunks: 1_480,
            skipped_unchanged_chunks: 910,
            deleted_objects: 4,
            failed_events: 1,
            dlq_count: 1,
            last_sync_ms: SAMPLE_TS_MS,
            last_error: Some("upstream timeout".to_owned()),
        },
        dlq_entries: vec![AutoRagDlqEntry {
            entry_id: "dlq-0001".to_owned(),
            policy_id: "kb-docs-sync".to_owned(),
            event_type: "object.put".to_owned(),
            bucket: "knowledge-base".to_owned(),
            object_key: "guides/large.md".to_owned(),
            error: "upstream timeout".to_owned(),
            retry_count: 3,
            failed_at_ms: SAMPLE_TS_MS - 5_000,
        }],
        dlq_next_cursor: None,
    };
    let replay = AutoRagReplayReply {
        policy_id: "kb-docs-sync".to_owned(),
        attempted: 1,
        recovered: 1,
        still_failing: 0,
        replayed_ids: vec!["dlq-0001".to_owned()],
        status: status.clone(),
    };
    Ok((raw_policy, status, replay))
}

fn sample_branch_contracts() -> Result<(BranchRef, BranchDiffReplyWire, MergeReport)> {
    let branch_ref = BranchRef {
        branch_id: BranchId::parse("exp-rerank-v2")?,
        parent_branch: Some(BranchId::parse("main")?),
        scope: BranchScope::Bucket("knowledge-base".to_owned()),
        base_generation: 88,
        base_timestamp_ms: SAMPLE_TS_MS - 120_000,
        created_at_ms: SAMPLE_TS_MS - 120_000,
        overlay_key_count: 14,
        status: BranchStatus::Active,
        owner: None,
    };
    let diff_entry = BranchDiffEntry {
        service: MemberService::S3,
        key: DiffKey::S3 {
            bucket: "docs-bucket".to_owned(),
            key: "docs/a.md".to_owned(),
            version_id: None,
        },
        change: BranchDiffKind::Modified,
        base_etag: Some("etag-base".to_owned()),
        branch_etag: Some("etag-branch".to_owned()),
        main_etag: Some("etag-main".to_owned()),
    };
    let diff = BranchDiffReplyWire {
        source_branch: "exp-rerank-v2".to_owned(),
        target_branch: "main".to_owned(),
        entries: vec![diff_entry.clone()],
        next_cursor: None,
    };
    let merge = MergeReport {
        merge_id: "merge-sample-1".to_owned(),
        source_branch: BranchId::parse("exp-rerank-v2")?,
        target_branch: BranchId::parse("main")?,
        strategy: MergeStrategy::FailOnConflict,
        applied: 13,
        skipped: 1,
        conflicts: vec![diff_entry],
        committed_generation: Some(89),
        merged_at_ms: SAMPLE_TS_MS,
    };
    Ok((branch_ref, diff, merge))
}

fn sample_projections() -> Result<(ProjectionRef, ProjectionRef)> {
    let rbac = ProjectionRbacScope {
        owner_principal: "alice".to_owned(),
        allowed_principals: vec!["bob".to_owned()],
        allow_read_roles: vec!["analyst".to_owned()],
        allow_write_roles: vec!["trainer".to_owned()],
        read_only_for_non_owners: true,
    };
    rbac.validate()?;

    let s3_ro = ProjectionRef {
        projection_id: ProjectionId::parse("proj-lake-ro")?,
        export_path: "/lake/parquet".to_owned(),
        source: ProjectionSource::S3Bucket {
            bucket: "analytics-lake".to_owned(),
            prefix: "parquet/".to_owned(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: rbac.clone(),
        file_count: 1_240,
        dir_count: 32,
        total_bytes: 536_870_912,
        copied_bytes: 0,
        created_at_ms: SAMPLE_TS_MS - 600_000,
    };
    let oci_cow = ProjectionRef {
        projection_id: ProjectionId::parse("proj-oci-cow")?,
        export_path: "/models/llama".to_owned(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "ml/weights".to_owned(),
            reference: "v4".to_owned(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse("exp-rerank-v2")?,
        },
        rbac,
        file_count: 42,
        dir_count: 4,
        total_bytes: 16_000_000_000,
        copied_bytes: 0,
        created_at_ms: SAMPLE_TS_MS - 300_000,
    };
    Ok((s3_ro, oci_cow))
}

fn sample_shield_contracts() -> Result<(ShieldStatusReply, RestoreWormReply, UnquarantineReply)> {
    let policy = ShieldPolicy {
        exempt_principals: vec!["svc:backup".to_owned()],
        exempt_buckets: vec!["archive-encrypted".to_owned()],
        ..ShieldPolicy::default()
    };
    let lock = WormLockRecord {
        lock_id: "worm-0001".to_owned(),
        target: WormLockTarget {
            scope: "bucket:finance".to_owned(),
            snapshot_id: "snap-pre-0001".to_owned(),
            branch_id: Some("main".to_owned()),
            base_generation: 120,
            principal_id: "user:compromised".to_owned(),
            reason: "suspected ransomware burst".to_owned(),
        },
        retain_until_ms: SAMPLE_TS_MS + 86_400_000,
        sealed_at_ms: SAMPLE_TS_MS,
        sealed_by: "gamja-shield".to_owned(),
    };
    let principal = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "user:compromised".to_owned(),
            reason: "suspected ransomware burst".to_owned(),
            worm_lock_id: Some("worm-0001".to_owned()),
        },
        incident_id: "inc-sec-0001".to_owned(),
        quarantined_at_ms: SAMPLE_TS_MS,
        quarantined_by: "gamja-shield".to_owned(),
    };
    let status = ShieldStatusReply {
        policy_revision: 0_u64,
        policy,
        active_worm_locks: vec![lock.clone()],
        quarantined_principals: vec![principal.clone()],
        suspected_alerts_total: 1,
    };
    status.validate()?;

    let restore = RestoreWormReply {
        restored: true,
        lock,
        target_scope: "bucket:finance".to_owned(),
        target_generation: 120,
        restored_at_ms: SAMPLE_TS_MS + 60_000,
    };
    let unquarantine = UnquarantineReply {
        unquarantined: true,
        principal,
    };
    Ok((status, restore, unquarantine))
}

fn sample_erasure(healthy_nodes: usize) -> ErasureSummaryReply {
    let policy = ErasurePolicy::Auto;
    transport::control::ErasureStatusReply {
        policy,
        healthy_nodes,
        resolution: resolve_scheme(policy, healthy_nodes, 0, false, None),
        active_policy_id: "default".to_owned(),
    }
    .into()
}

fn sample_ops_contracts() -> (
    DoctorReport,
    PreflightReport,
    ErasureSummaryReply,
    AdminOpReply,
    AuditListReply,
) {
    let checks = vec![
        DoctorCheckItem {
            id: "quorum-health".to_owned(),
            category: "replication".to_owned(),
            status: DoctorCheckStatus::Pass,
            summary: "all replica groups hold strict majority quorum".to_owned(),
            remediation: None,
        },
        DoctorCheckItem {
            id: "scrub-age".to_owned(),
            category: "durability".to_owned(),
            status: DoctorCheckStatus::Warn,
            summary: "one stripe pending scheduled scrub".to_owned(),
            remediation: Some("trigger reconcile sweep".to_owned()),
        },
    ];
    let doctor = DoctorReport::from_checks(SAMPLE_TS_MS, checks.clone());
    let preflight = PreflightReport {
        generated_at_ms: SAMPLE_TS_MS,
        ready: true,
        checks,
        limits: Some(ZeroKnobLimits {
            effective_ram_bytes: 16 * 1024 * 1024 * 1024,
            page_cache_bytes: 6 * 1024 * 1024 * 1024,
            write_buffer_bytes: 2 * 1024 * 1024 * 1024,
            metadata_cache_bytes: 1024 * 1024 * 1024,
            worker_threads: 8,
            io_queues: 4,
            max_concurrent_rebalance: 2,
            scrub_iops_limit: 1_000,
            max_open_files: 65_536,
        }),
    };
    let erasure = sample_erasure(3);
    let execute = AdminOpReply {
        ok: true,
        audit_seq: 109,
        audit_hash: [0xDD; 32],
        outcome: "applied".to_owned(),
        detail: "node-02 cordoned".to_owned(),
        payload_json: None,
    };
    let audit = AuditListReply {
        entries: vec![AuditEntry {
            seq: 109,
            timestamp_ms: SAMPLE_TS_MS,
            actor: "admin".to_owned(),
            actor_role: PeerRole::Console,
            action: "node_cordon".to_owned(),
            target: "node-02".to_owned(),
            confirmation_digest: Some("cc".repeat(32)),
            outcome: "applied".to_owned(),
            detail: "node-02 cordoned".to_owned(),
            prev_hash: [0x11; 32],
            entry_hash: [0xDD; 32],
        }],
        head_seq: 109,
        head_hash: [0xDD; 32],
        has_more: false,
    };
    (doctor, preflight, erasure, execute, audit)
}

/// Every guarded action and each variant with its own consequence, as a browser sends it.
const PREVIEWED_OPS: &str = r#"
{"action":"join_token_issue","role":"agent"}
{"action":"join_token_issue","role":"controller","node_hint":"node-9","ttl_secs":5400,"max_uses":3}
{"action":"join_token_revoke","token_id":"0a1b2c3d4e5f60718293a4b5c6d7e8f9"}
{"action":"node_cordon","target_node_id":"node-2","reason":"디스크 교체 <b>#12</b> {target}"}
{"action":"node_uncordon","target_node_id":"node-2","reason":"  "}
{"action":"node_drain","target_node_id":"node-2"}
{"action":"node_maintenance","target_node_id":"node-2","reason":"new power supply"}
{"action":"repl_step_down","target_node_id":"node-2","group":"01010101010101010101010101010101","expected_term":9007199254740993}
{"action":"repl_promote","target_node_id":"node-3","group":"01010101010101010101010101010101","min_required_order":18446744073709551615}
{"action":"repl_promote","target_node_id":"node-3","group":"01010101010101010101010101010101","min_required_order":0,"peers":[{"replica":"02020202020202020202020202020202","node":"node-4","rpc_addr":"10.0.0.4:7000"}]}
{"action":"repl_reconcile","target_node_id":"node-2"}
{"action":"gc_trigger","target_node_id":"node-2","mark_timeout_ms":600000}
{"action":"gc_trigger","target_node_id":"node-2","dry_run":true}
{"action":"seal_segment","target_node_id":"node-2"}
{"action":"seal_segment","target_node_id":"node-2","dry_run":true}
{"action":"device_op","target_node_id":"node-2","request":{"op":"grow","device":1}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"grow","device":1,"capacity_bytes":9007199254740993}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"join","candidate":0}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"join","candidate":2,"capacity_bytes":4000787030016}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"replace","device":0,"candidate":1}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"remove","device":4294967295}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"drain","device":3,"timeout_ms":60000}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"drain"}}
{"action":"device_op","target_node_id":"node-2","request":{"op":"drain","timeout_ms":60000}}
{"action":"table_split_partition","table":"orders","partition_id":9007199254740993}
{"action":"table_split_partition","table":"orders","partition_id":3,"split_key_hex":"6d3a","expected_epoch":12}
{"action":"table_compact_vectors","table":"docs","index_name":"embedding"}
{"action":"table_compact_vectors","table":"docs","index_name":"embedding","partition_id":3}
{"action":"scrub_iops_set","target_node_id":"node-2","iops_limit":50000}
{"action":"rebalance_throttle_set","target":"cluster","mbps":1000}
{"action":"rebalance_throttle_set","target":"node-2","mbps":10}
{"action":"rack_drain","rack_id":"rack-b1","reason":"floor work"}
"#;

/// The replies of the real preview endpoint; only the signed token and the clock are fixed.
async fn sample_admin_op_previews() -> Result<Vec<serde_json::Value>> {
    let h = DirectHarness::start("pw-ops-123456", None, None, None).await?;
    let adm = Session::login_local(&h.origin, "pw-ops-123456").await;
    let mut previews = Vec::new();
    for op in PREVIEWED_OPS.trim().lines() {
        let request = format!(r#"{{"op":{op}}}"#);
        let mut preview = adm.post_j("/console/api/admin/ops/preview", &request).await;
        preview["confirmation_token"] = "tok.v1.signed".into();
        preview["expires_at"] = 1_794_582_060.into();
        previews.push(preview);
    }
    h.shutdown().await?;
    Ok(previews)
}

fn sample_auth_and_hooks() -> Result<(
    ExternalAuthConfig,
    HookConfig,
    HookDlqEntry,
    OutboxEventRecord,
)> {
    let auth = ExternalAuthConfig {
        revision: 7,
        oidc: OidcExternalAuthConfig {
            enabled: true,
            preset: OidcPreset::Okta,
            issuer_url: "https://idp.example.com/oauth2/default".to_owned(),
            client_id: "gamja-console".to_owned(),
            client_secret_masked: Some("****abcd".to_owned()),
            admin_claim: "groups".to_owned(),
            admin_value: "gamja-admins".to_owned(),
        },
        saml: SamlExternalAuthConfig {
            enabled: false,
            idp_metadata_url: None,
            idp_metadata_xml: None,
            sp_entity_id: Some("urn:gamja:console".to_owned()),
            acs_url: Some("https://console.example.com/console/auth/saml/acs".to_owned()),
        },
        scim: ScimExternalAuthConfig {
            enabled: true,
            token_masked: Some("****9876".to_owned()),
            scim_endpoint: Some("https://console.example.com/scim/v2".to_owned()),
        },
        workload_oidc_issuers: vec![WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "k8s-prod".to_owned(),
            issuer_url: "https://oidc.eks.example.com/id/1234".to_owned(),
            audiences: vec!["sts.gamja.internal".to_owned()],
            allowed_algorithms: vec!["RS256".to_owned()],
            jwks_uri_override: None,
            pinned_jwks: None,
            enabled: true,
        }],
        updated_at_ms: SAMPLE_TS_MS,
    };
    let hook = HookConfig {
        id: "ops-slack".to_owned(),
        name: "Ops Alerts".to_owned(),
        preset: HookTargetPreset::Slack,
        url: "https://hooks.example.com/services/ops".to_owned(),
        secret_masked: Some("****4321".to_owned()),
        enabled: true,
        dedup_window_secs: 60,
        filter: HookEventFilter {
            event_types: vec!["io.gamja.node.degraded".to_owned()],
            min_severity: EventSeverity::Warning,
            subjects: vec!["node-*".to_owned()],
            tenant_scope: None,
        },
    };
    hook.validate()?;

    let event = CloudEvent::new(
        "evt-0001",
        "gamja://controller/ctrl-01",
        "io.gamja.node.degraded",
        SAMPLE_TS_MS,
        "node-02",
        EventSeverity::Warning,
        serde_json::json!({
            "summary": "node-02 heartbeat delayed",
            "node_id": "node-02"
        }),
    );
    event.validate()?;

    let dlq = HookDlqEntry {
        incarnation: 7,
        entry_id: "hdlq-0001".to_owned(),
        hook_id: "ops-slack".to_owned(),
        event: event.clone(),
        attempts: 5,
        last_error: "HTTP 502 Bad Gateway".to_owned(),
        last_http_status: Some(502),
        failed_at_ms: SAMPLE_TS_MS,
    };
    let outbox = OutboxEventRecord {
        seq: 44,
        event,
        created_at_ms: SAMPLE_TS_MS,
    };
    outbox.validate()?;
    Ok((auth, hook, dlq, outbox))
}

fn sample_dashboard_snapshot() -> Result<Snapshot> {
    let spaces = vec![StorageSpaceUsage {
        kind: StorageSpaceKind::Bucket,
        id: "knowledge-base".to_owned(),
        name: "knowledge-base".to_owned(),
        dataset: Some(10),
        logical_bytes: Some(104_857_600),
        stored_bytes: Some(52_428_800),
        item_count: Some(120),
        truncated: false,
        read_only: false,
        owner: Some("alice".to_owned()),
        updated_at_ms: Some(SAMPLE_TS_MS),
    }];
    let summary = StorageUsageSummary::from_spaces(&spaces, false, SAMPLE_TS_MS);
    let snap = Snapshot {
        source: "cluster".to_owned(),
        captured_at_ms: SAMPLE_TS_MS,
        runtime: Runtime {
            started_at_ms: SAMPLE_TS_MS - 86_400_000,
            name: "gamja-agent".to_owned(),
            version: "0.4.0".to_owned(),
            uptime_seconds: 86_400,
            state: "active".to_owned(),
            transactions: 4,
            read_views: 12,
            write_waiters: 0,
        },
        volume: Volume {
            id: "vol-prod-01".to_owned(),
            generation: 128,
            capacity_bytes: 1_000_000_000_000,
            committed_bytes: 250_000_000_000,
            append_only: false,
            buffered_io: false,
        },
        memory: Memory {
            accounted_bytes: 2_147_483_648,
            cache_bytes: 1_610_612_736,
            budget_bytes: 8_589_934_592,
            rss_bytes: Some(2_400_000_000),
            idle_target_bytes: 1_073_741_824,
        },
        performance: Performance {
            read_iops: Some(4_200.0),
            write_iops: Some(1_850.0),
            read_bytes_per_second: Some(128_000_000.0),
            write_bytes_per_second: Some(64_000_000.0),
            p50_ms: Some(0.75),
            p95_ms: Some(2.10),
            p99_ms: Some(3.25),
            errors_per_second: Some(0.0),
            compression_ratio: Some(1.8),
            dedup_ratio: Some(1.3),
        },
        devices: vec![sample_device()],
        services: vec![Service {
            name: "s3-gateway".to_owned(),
            state: "running".to_owned(),
            endpoint: Some("https://s3.example.com".to_owned()),
            detail: "healthy".to_owned(),
        }],
        jobs: vec![Job {
            id: 7,
            updated_at_ms: SAMPLE_TS_MS,
            name: "scrub".to_owned(),
            state: "running".to_owned(),
            progress: Some(0.75),
            detail: "verifying cold stripes".to_owned(),
        }],
        notices: vec![Notice {
            level: "info".to_owned(),
            title: "Tier 2 auto-seal active".to_owned(),
            detail: "RS(2+1) active across 3 nodes".to_owned(),
        }],
        history: vec![Sample {
            at_ms: SAMPLE_TS_MS,
            read_iops: Some(4_200.0),
            write_iops: Some(1_850.0),
            p99_ms: Some(3.25),
            rss_bytes: Some(2_400_000_000),
            accounted_bytes: 2_147_483_648,
        }],
        history_hour: Vec::new(),
        history_six_hours: Vec::new(),
        analysis: Some(CapacityAnalysisDto {
            allocated_extent_bytes: 250_000_000_000,
            reusable_extent_bytes: 12_000_000_000,
            unallocated_extent_bytes: 738_000_000_000,
            reserved_bytes: 1_073_741_824,
            captured_at_ms: SAMPLE_TS_MS,
            generation: 128,
            unique_logical_bytes: 180_000_000_000,
            stored_payload_bytes: 110_000_000_000,
            manifest_references: 42_000,
            unique_chunks: 18_500,
            referenced_logical_bytes: 234_000_000_000,
            metadata_record_bytes: 268_435_456,
        }),
        management: vec!["analyze".to_owned(), "drain".to_owned()],
        candidates: vec!["/dev/nvme1n1".to_owned()],
        candidate_states: vec![CandidateState::NewImagePath],
        unapproved_devices: vec!["/dev/nvme2n1".to_owned()],
        storage_usage: spaces,
        storage_usage_summary: Some(summary),
    };
    snap.validate()?;
    Ok(snap)
}

async fn sample_autopilot_unconfigured() -> Result<serde_json::Value> {
    let proxy = AutopilotProxy::new(None, None)?;
    let reply = proxy
        .forward_route(true, false, "/console/api/autopilot/status", Bytes::new())
        .await?;
    assert_eq!(reply.status, http::StatusCode::OK);
    serde_json::from_slice(&reply.body).map_err(Error::backend)
}

fn sample_vector_search_responses() -> (HybridSearchResp, MultiVecSearchResp) {
    let hybrid = HybridSearchResp {
        table: "docs_rag".to_owned(),
        table_id: 42,
        result: HybridQueryResp {
            items: vec![
                HybridScoredItem {
                    key: TableKey {
                        pk: KeyScalar::String("doc#1".to_owned()),
                        sk: Some(KeyScalar::Number("1".to_owned())),
                    },
                    item: Some(BTreeMap::from([
                        ("doc_id".to_owned(), AttributeValue::S("doc#1".to_owned())),
                        (
                            "title".to_owned(),
                            AttributeValue::S("NVMe Latency".to_owned()),
                        ),
                    ])),
                    score: 0.9375,
                    dense_rank: Some(1),
                    sparse_rank: Some(2),
                },
                HybridScoredItem {
                    key: TableKey {
                        pk: KeyScalar::String("doc#2".to_owned()),
                        sk: None,
                    },
                    item: None,
                    score: 0.5,
                    dense_rank: None,
                    sparse_rank: None,
                },
            ],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 64,
                selectivity_bps: 1200,
            }),
        },
    };
    let multivec = MultiVecSearchResp {
        table: "docs_rag".to_owned(),
        table_id: 42,
        result: MultiVectorQueryResp {
            items: vec![
                ScoredTableItem {
                    key: TableKey {
                        pk: KeyScalar::String("doc#1".to_owned()),
                        sk: Some(KeyScalar::Number("1".to_owned())),
                    },
                    item: Some(BTreeMap::from([(
                        "doc_id".to_owned(),
                        AttributeValue::S("doc#1".to_owned()),
                    )])),
                    score: 0.875,
                },
                ScoredTableItem {
                    key: TableKey {
                        pk: KeyScalar::String("doc#2".to_owned()),
                        sk: None,
                    },
                    item: None,
                    score: 0.625,
                },
            ],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 32,
                selectivity_bps: 500,
            }),
        },
    };
    (hybrid, multivec)
}

/// What the vector workbench sends for an exact match on the typed text ` 007 `.
fn sample_hybrid_search_request() -> Value {
    json!({
        "dense_index": "vec_idx", "dense_vector": [0.1, 0.2, 0.3, 0.4],
        "sparse_index": null, "text_query": null, "fusion": null,
        "payload_filter": {"Eq": {"attribute": "tenant", "value": {"Keyword": " 007 "}}},
        "top_k": 10, "include_item": true, "explain": true
    })
}

async fn build_fixture() -> Result<WireContractsFixture> {
    let (hybrid_search_response, multivec_search_response) = sample_vector_search_responses();
    let (auto_rag_policy, auto_rag_status_reply, auto_rag_replay_reply) = sample_auto_rag()?;
    let (branch_ref, branch_diff_reply, merge_report) = sample_branch_contracts()?;
    let (projection_ref_s3_ro, projection_ref_oci_cow) = sample_projections()?;
    let (shield_status_reply, restore_worm_reply, unquarantine_reply) = sample_shield_contracts()?;
    let (
        doctor_report,
        preflight_report,
        erasure_summary_reply,
        admin_op_execute_reply,
        audit_log_reply,
    ) = sample_ops_contracts();
    let (external_auth_config, hook_config, hook_dlq_entry, outbox_event_record) =
        sample_auth_and_hooks()?;

    Ok(WireContractsFixture {
        cluster_view: sample_cluster_view()?,
        agent_card_view: sample_agent_card()?,
        table_overview_view: sample_table_overview(true)?,
        table_overview_view_null_metrics: sample_table_overview(false)?,
        table_telemetry_summary: sample_table_telemetry(),
        hybrid_search_request: sample_hybrid_search_request(),
        hybrid_search_response,
        multivec_search_response,
        cluster_telemetry_summary: sample_cluster_telemetry()?,
        autopilot_status_unconfigured: sample_autopilot_unconfigured().await?,
        auto_rag_policy,
        auto_rag_status_reply,
        auto_rag_replay_reply,
        branch_ref,
        branch_diff_reply,
        merge_report,
        projection_ref_s3_ro,
        projection_ref_oci_cow,
        shield_status_reply,
        restore_worm_reply,
        unquarantine_reply,
        doctor_report,
        preflight_report,
        zero_node_erasure: sample_erasure(0),
        erasure_summary_reply,
        admin_op_previews: sample_admin_op_previews().await?,
        admin_op_execute_reply,
        audit_log_reply,
        external_auth_config,
        hook_config,
        hook_dlq_entry,
        outbox_event_record,
        snapshot: sample_dashboard_snapshot()?,
    })
}

#[tokio::test]
async fn console_wire_contracts_match_committed_ts_fixture() -> Result<()> {
    let fixture = Box::pin(build_fixture()).await?;
    let mut rendered = serde_json::to_string_pretty(&fixture).map_err(Error::backend)?;
    rendered.push('\n');

    let path = fixture_path();
    if std::env::var("UPDATE_TS_CONTRACTS").as_deref() == Ok("1") {
        model::fs::atomic_write(&path, rendered.as_bytes(), None)?;
    }

    let committed = model::fs::read_text(&path, MAX_FIXTURE_BYTES).unwrap_or_else(|err| {
        panic!(
            "failed to read committed TS wire-contract fixture {}: {err}\n\
             Run `UPDATE_TS_CONTRACTS=1 cargo test -p gamja-console --test ts_wire_contract` to generate it.",
            path.display()
        )
    });

    assert_eq!(
        committed,
        rendered,
        "Rust Console API wire serialization drifted from {}.\n\
         If this contract change is intentional, run:\n\
         UPDATE_TS_CONTRACTS=1 cargo nextest run --config-file .config/nextest.toml --locked -p gamja-console --test ts_wire_contract --profile fast\n\
         and update crates/dashboard/web/src/lib/types/* to match.",
        path.display()
    );
    Ok(())
}

#[tokio::test]
async fn every_vector_route_reads_only_the_contract_forms() -> Result<()> {
    let h = TlsClusterHarness::start("pw-vector-123", None, true).await?;
    let mut schema = seeded_docs_vec_table().get_table_schema(TableId(7))?;
    schema.id = TableId(77);
    h.tables.create_table(&schema)?;
    let admin = Session::login_local(&h.origin, "pw-vector-123").await;

    let eq = |value: Value| json!({"Eq":{"attribute":"price","value":value}});
    let nested = |n| (0..n).fold(eq(json!({"Int":1})), |p, _| json!({"Or":[p]}));
    let numbers = r#"[{"Int":-3},{"Float":0.5},{"Float":1e21},{"Int":9007199254740992},{"Float":9223372036854775808}]"#;
    let numbers: Vec<Value> = serde_json::from_str(numbers).unwrap();
    let good = numbers
        .into_iter()
        .map(eq)
        .chain([nested(15), Value::Null])
        .map(|f| (f, true));
    let loose = r#"[{"eq":{"attribute":"a","value":{"Int":1}}},{"and":[{"BoolEq":{"attribute":"a","value":true}}]},{"Or":[]},
        {"In":{"attribute":"a","values":["x"]}},{"Range":{"attribute":"a","min":"1"}},{"Range":{"attribute":"a"}},
        {"bool_eq":{"attribute":"a","value":true}},{"tag_contains_any":{"attribute":"a","tags":["x"]}}]"#;
    let mut bad: Vec<Value> = serde_json::from_str(loose).unwrap();
    bad.extend([json!("x"), json!(5), json!(0.5), json!(true)].map(eq));
    bad.extend([json!({"Or":[eq(json!(5))]}), nested(16)]);
    let filters = good.chain(bad.into_iter().map(|f| (f, false)));
    let mut cases: Vec<_> = filters
        .map(|(f, ok)| (json!({"payload_filter":f}), ok))
        .collect();
    cases.extend([(json!({}), true), (json!({"explain":false}), true)]);
    let multi = json!({"index_name":"mv_colbert","query_vectors":[[0.5]]});
    let text = json!({"dense_index":" ","sparse_index":"bm25_body","text_query":"nvme"});
    let fusions = r#"["rrf",{"Rrf":{}},{"rrf":{"k":60}},{"type":"rrf"},{"Rrf":{"k":0}},{"strategy":"linear","dense_weight":1,"sparse_weight":1},
        {"WeightedLinear":{"dense_weight":-1,"sparse_weight":2}},{"WeightedLinear":{"dense_weight":0,"sparse_weight":0}}]"#;
    let fusions: Vec<Value> = serde_json::from_str(fusions).unwrap();
    // The bootstrap admin may not sign a search, so a decoded user hybrid request ends with 401.
    for (route, base, accepted) in [
        ("tables/docs-vec/multivec-search", &multi, 200),
        ("user/tables/docs-vec/multivec-search", &multi, 200),
        ("tables/docs-vec/hybrid-search", &text, 200),
        ("user/tables/docs-vec/hybrid-search", &text, 401),
    ] {
        if base == &text && accepted == 200 {
            cases.push((sample_hybrid_search_request(), true));
            cases.extend(fusions.iter().map(|f| (json!({"fusion":f}), false)));
        }
        for (case, ok) in &cases {
            let mut body = base.clone();
            let fields = body.as_object_mut().unwrap();
            fields.extend(case.as_object().unwrap().clone());
            let reply = admin
                .post(&format!("/console/api/{route}"), &body.to_string())
                .await;
            let status = if *ok { accepted } else { 400 };
            assert_eq!(reply.status, status, "{route} {case}: {:?}", reply.text());
            if status == 200 {
                let plan = &reply.json::<Value>().unwrap()["plan"];
                assert_eq!(plan.is_object(), case["explain"] != false, "{route} {case}");
            }
        }
    }
    h.shutdown().await
}
