"""Check nextest discovery, execution and deadlines against the checked-in profiles."""
import math
from pathlib import Path
import re
import tomllib
import xml.etree.ElementTree as ET

CONFIG = Path(__file__).resolve().parents[2] / ".config/nextest.toml"
# Contracts between the scheduled fixtures and their PR witnesses. Only the
# nextest profiles select tests. This table verifies discovery in each binary.
WITNESSES = {
    "gamja-agent": (
        "table_runtime::auto_rag::bucket_tests::ac1_backfill_10k_objects_and_crash_restart_resume_zero_reembeds",
        "table_runtime::auto_rag::bucket_tests::ac1_backfill_restart_zero_reembeds", 1),
    "gamja-gw-rdb::data_api_result_cap": (
        "data_api_max_rows_and_max_bytes_cap_five_million_row_select",
        "data_api_max_rows_and_max_bytes_cap", 0),
    "volume::integration": (
        "transaction_store::delta_overlay_sustained_20k_ops_bg_flush_drop_join_and_rpo0_recovery",
        "transaction_store::delta_overlay_bg_flush_drop_join_and_rpo0_recovery", 1),
}

# Additional scenarios in mixed fast harnesses that run on main. Match the
# package and complete function name. New names run by default, even inside
# fault-related modules. Real-sync tests remain owned by the nextest profile.
PR_DEFERRED = {
    "auth": {
        "exact_capacity_limits_expiry_restart_and_failover",
        "multi_shard_concurrent_exact_capacity_and_failover",
        "rotation_at_capacity_is_atomic_and_survives_restart",
        "static_key_durable_counts_survive_restart_failover_policy_transition_and_cleanup",
    },
    "autopilot": {
        "a24_in_flight_ticket_persisted_before_tier2_rpc_prevents_reexecution_after_crash",
        "audit_checkpoint_persists_across_eviction_and_rejects_tamper_on_restart",
        "failover_uses_only_the_affected_groups_standby_in_either_order",
    },
    "branch": {
        "ac3_crash_between_batch_build_and_commit_leaves_zero_skew",
    },
    "filesystem": {
        "interrupted_tree_copy_stays_hidden_and_reclaims_after_restart",
    },
    "function": {
        "automatic_sqs_transfer_preserves_exact_attempts_after_restart_and_delayed_drain",
        "cleanup_survives_outage_and_gateway_restart_on_four_shards",
        "execution_claim_survives_unknown_commit_restart_and_receipt_race",
        "findings_2_and_10_four_shard_durable_restart_failover_uniqueness_and_zero_residual",
    },
    "gamja-agent": {
        "ac2_step2_fault_compensates_and_step1_crash_resumes_after_lease",
        "cdc_images_survive_four_shard_failover",
        "clean_k4_agent_starts_and_restarts_without_legacy_lambda_state",
        "cluster_mode_adopts_existing_ids_survives_restart_and_fails_closed_on_conflict",
        "conditional_abort_releases_changed_digest_at_exact_deadline_after_restart",
        "crash_after_owner_commit_before_memory_update_recovers_exact_usage_for_objects_and_files",
        "crash_before_publish",
        "direct_mode_ids_are_stable_disjoint_and_never_reused_across_restart",
        "durable_table_hybrid_vector_rpcs_restart_and_metrics",
        "expiry_decided_before_failover_rechecks_locks_replicated_while_following",
        "finding3_partial_anchor_crash_and_concurrent_main_writes_preserve_immutable_cut",
        "finding5_failed_compensation_deletion_persists_compensating_and_retries_after_restart",
        "gateway_recovers_direct_reservation_after_restart_and_route_refresh",
        "injected_accounting_failure_commits_neither_payload_nor_counter",
        "journal_fence_requires_reopen_before_worker_restart",
        "k4_generation_fork_retains_owning_snapshot_across_restart_and_holds_only_its_generation",
        "k4_primary_to_follower_failover_preserves_committed_projection_and_zero_residual_routes",
        "moved_abort_survives_restart_and_gateway_replay_fences_old_siblings",
        "reindex_repairs_acknowledged_changes_across_restart_before_binding",
        "replay_window_and_action_generations_survive_restart",
        "restart_after_decision_before_any_delivery_redrives_the_whole_set",
        "restart_before_first_prepare_expires_or_loses_to_live_commit",
        "restart_resume_first_listing_starts_from_persisted_cursor",
        "retired_inode_writes_and_shared_links_account_exactly_across_owner_restart",
        "sigkill_recovery_across_block_files_objects_and_state_on_one_agent",
        "stale_plan_executed_after_restart_rechecks_the_durable_lock",
        "table_merge_checkpoint_and_cdc_and_bucket_receipts_survive_primary_loss_and_follower_restart",
        "table_merge_restart_after_mid_page_and_last_effect_keeps_exact_cdc_and_source_fence",
        "table_schema_reconciliation_reclaims_pin_after_restart_between_delete_and_unpin",
        "three_node_daemon_mtls_quorum_sigkill_catchup_rs_bitrot_heal_and_auth",
        "tier1_durability_bridge_tkv1_fencing_crash_replay_and_failover",
        "tier1_quorum_fault_injection_and_tier2_lrc_12_2_2_over_tcp",
        "wave16a_k4_restart_persistent_quota_ledger_and_retirement_eviction",
        "wave16b_autorag_pre_create_table_multishard_zero_dups_short_circuit_and_restart",
        "wave17c_k4_branched_s3_overlays_replicate_via_kv_durability_and_survive_failover",
        "wave18c_k4_agent_object_branch_retire_failover_and_zero_residual",
        "wave18c_k4_agent_table_restart_drop_and_zero_residual",
    },
    "gamja-autopilot": {
        "selected_mode_survives_failed_write_restart_and_standby_takeover",
    },
    "gamja-console": {
        "boot_sync_restores_oidc_saml_scim_and_secrets_after_console_restart",
        "first_controller_save_preserves_static_oidc_and_scim_secrets_across_sync_and_restart",
        "migration_crosses_short_pages_after_restart_with_unresolved_prefix",
        "upgrade_migration_adopts_unrelated_prefix_and_no_prefix_and_resumes_after_crash",
    },
    "gamja-controller": {
        "a30_hook_dlq_ids_survive_restart_without_collision_or_overwrite",
        "current_valid_report_updates_topology_and_roles_and_survives_restart",
        "leader_failover_respects_leader_grace_window_zero_false_failovers",
        "one_commit_epoch_failover_across_55_groups_in_single_raft_commit",
        "outbox_dispatcher_resumes_from_persisted_cursor_after_failover_and_restart",
        "schema_publication_recovers_across_partial_fanout_and_controller_restart",
        "three_node_group_commit_follower_reads_failover_under_3s_and_two_down_fails_closed",
    },
    "gamja-csi": {
        "capacity_accounting_stays_exact_across_concurrent_creates_deletes_and_restart",
    },
    "gamja-gw-nfs": {
        "projection_shard_ids_survive_restarts_replicas_and_collisions",
    },
    "gamja-gw-table": {
        "coordinator_crash_and_transport_failure_between_prepare_and_commit_never_caches_token",
    },
    "gamja-operator": {
        "leader_election_single_leader_and_failover_within_one_lease",
    },
    "id-vault": {
        "directory_email_proof_is_bound_across_scim_and_idp_restarts",
        "publication_survives_abort_restart_and_follower_promotion",
        "signed_registry_restart_and_follower_promotion",
    },
    "kvstore": {
        "zadd_aborts_after_former_chunk_then_preserves_unknown_commit_on_restart",
    },
    "nfs": {
        "crash_restart_invalidates_stateids_and_handoff_respects_expired_leases",
        "locks_conflict_split_unlock_and_restart_reclaim_eligibility",
        "routed_owners_isolate_handles_pagination_batches_and_tcp_dispatch_across_restart",
    },
    "pool": {
        "branch_create_failure_publishes_nothing_and_same_id_retry_converges_after_restart",
        "branch_overlay_write_batch_zero_cow_gen_bump_and_wal_crash_recovery",
        "clone_and_shared_manifest_publish_one_root_check_guards_and_survive_gc_aborts_and_io_faults",
        "cold_frame_crash_recovers_latest_acknowledged_data",
        "delayed_quorum_projection_promotion_and_restart",
        "enospc_storage_full_fails_closed_preserves_data_and_recovers_after_grow",
        "explicit_history_release_respects_each_pin_across_restart",
        "full_overwrites_retire_superseded_receipts_and_allow_unlink_and_replace_across_restart",
        "injected_io_faults_during_object_publication_fence_and_recover_atomically",
        "interrupted_binding_leaves_unbound_root_fail_closed_and_retry_succeeds",
        "interrupted_cold_frame_reclamation_replays_durable_release_intent_after_restart",
        "local_boundary_untrusted_time_retry_and_restart",
        "lost_catalog_publish_retains_staging_and_same_id_retry_converges_after_restart",
        "multi_span_overwrite_unlink_and_replace_succeed_under_small_op_cap_across_restart",
        "one_store_checkpoints_block_files_and_s3_and_replays_pending_decisions_after_sigkill",
        "over_budget_is_absent_from_three_replica_log_after_promotion_and_restart",
        "prepare_encoded_commit_failure_releases_puts_and_dedup_pins",
        "restart_with_only_intent_requires_new_decision",
        "seal_worm_snapshot_is_atomic_and_ignores_unsealed_crash_staging",
        "small_new_blob_prepares_in_one_cow_commit_and_commits_via_wal_with_crash_recovery",
        "stream_put_outcomes_match_published_extents_including_restart_resume",
        "tier1_fetch_log_catchup_after_restart_and_bounded_pruning_fail_closed",
        "tier1_multishard_k4_uniform_replication_fencing_restart_and_failover",
        "timestamp_cut_is_unavailable_after_restart_before_history_reclamation",
        "tkv1_conditional_guards_enforce_commit_order_across_primary_follower_and_failover",
        "tkv1_standalone_and_quorum_replication_with_crash_replay",
        "wave18c_k4_pool_blob_block_branch_zero_residual_and_failover",
    },
    "rdb": {
        "crash_between_dispatch_and_delivered_redelivers_once_after_lease_expiry",
        "rdb_directory_upgrade_resumes_after_restart_and_follower_takeover",
        "single_pk_order_pushdown_keyset_seek_and_restart_survival",
        "tx_manager_atomic_kv_outbox_survives_sqs_outage_and_restart_drain_with_zero_residual",
        "tx_manager_commit_seq_survives_restart_monotonically_across_four_shards",
        "wave17_1_multishard_begin_commit_cow_branch_and_restart_survival",
        "wave18c_k4_rdb_drop_index_table_database_restart_failover_and_zero_residual",
    },
    "registry": {
        "finalization_single_pass_producer_faults_and_digest_rejection",
    },
    "replication": {
        "archive_extension_term_boundary_checkpoint_restart_and_leader_change",
        "b1_compaction_metawal_before_delete_and_idempotent_restart_replay",
        "b2_concurrent_pin_release_and_checkpoint_preserve_exact_refcounts_across_restart",
        "crash_between_append_and_archive_reopens_and_keeps_replicating",
        "leadership_barrier_restart_before_and_after_quorum_restores_exact_floor",
        "orphan_delete_four_shard_restart_failover_and_zero_residual_cleanup",
        "topology_change_and_restart_failover_preserve_policy_and_zero_residual_shards_k4",
        "wave17b_embedded_slabfabric_crash_recovery_zero_external_files",
    },
    "s3": {
        "multi_chunk_charge_crash_recovery_reclaims_orphaned_reservation",
        "multi_chunk_intent_refund_crash_recovery_unpublished_published_and_zero_charge",
        "multi_chunk_part_refund_crash_recovery_exact_once_and_unrelated_upload_preserved",
    },
    "sqs": {
        "crash_before_commit_leaves_no_head_or_gap_and_retry_after_restart_stays_ordered",
        "failed_delete_keeps_receipt_retryable_and_restart_agrees_with_store",
        "failed_unpin_keeps_durable_deleting_state_across_restart_until_retry_succeeds",
        "persisted_receipt_gen_preserves_active_receipt_and_fences_prior_receipt_across_restart",
    },
    "stack": {
        "crash_after_every_driver_mutation_converges_with_no_duplicate_creates",
        "crash_mid_create_before_delete_replace_converges_without_duplicate_creates",
        "unchanged_and_removed_dependents_are_reconciled_before_old_identity_at_every_crash_boundary",
    },
    "table": {
        "atomic_primary_lsi_ttl_vector_crash_reopen_and_ttl_reaper",
        "cdc_retention_one_second_soak_survives_k4_restart_and_failover",
        "companion_conversion_survives_restart_and_promotion",
        "coordinator_crash_after_prepare_reclaims_expired_lock_and_fences_late_commit",
        "direct_and_branch_roots_survive_k4_restart_and_follower_takeover",
        "directory_upgrade_resumes_after_restart_and_follower_takeover",
        "drop_replays_committed_releases_after_restart_and_promotion",
        "function_aliases_migration_recovers_from_crash_in_every_phase",
        "gsi_batch_replay_and_crash_recovery_idempotency",
        "guarded_split_purge_requires_persisted_range_after_failover",
        "hidden_cleanup_serializes_with_activation_across_failover",
        "include_is_size_independent_on_main_and_branch_after_failover",
        "interrupted_hot_append_recovers_after_restart_and_promotion",
        "large_sparse_seal_restart_failover_thaw_and_drop",
        "legacy_view_change_preserves_range_across_failover",
        "one_snapshot_read_per_transition_across_restart_and_promotion",
        "opening_failure_and_bounded_retry_survive_restart_and_promotion",
        "pending_identity_survives_concurrent_delivery_restart_and_promotion",
        "persisted_split_replace_delete_and_failover",
        "pinned_and_inline_projection_parity_across_restart_and_failover",
        "point_reads_pin_post_fence_schema_across_restart_and_failover",
        "queued_fences_and_cdc_survive_restart_and_promotion",
        "spilled_rows_and_cdc_survive_k4_restart_and_failover",
        "sqs_tables_migration_intent_drain_crash_and_error_preserve_shared_extent",
        "sqs_tables_migration_recovers_from_crash_at_every_phase",
        "stream_generations_bound_gsi_cdc_survive_restart_and_reclaim_cleanly",
        "table_engine_rpo0_overlay_wal_crash_recovery",
        "wave18c_k4_table_delete_ttl_2pc_split_drop_zero_residual_and_failover",
        "website_rag_policies_index_and_search_after_failover",
    },
    "transport": {
        "controller_client_post_json_failover_safety_across_mtls_replicas",
        "crash_at_each_boundary_during_first_enrollment_selects_nothing_or_new",
        "crash_at_each_boundary_during_flat_layout_upgrade_keeps_root_paths_consistent",
        "crash_at_each_boundary_during_renewal_selects_one_complete_generation",
        "heartbeat_elides_descriptor_and_recovers_from_missing_descriptors_after_restart",
        "reply_framing_faults_after_send_are_ambiguous",
    },
    "volume": {
        "b9_post_wal_durability_never_returns_resource_exhausted_and_fences_lease_fault",
        "capacity_sweep_deduplicates_handles_timeout_and_fences_on_io_error",
        "drained_overlay_group_write_fault_fences_store_and_keeps_acknowledged_kv",
        "interrupted_first_checkpoint_recovers_previous_header_at_every_crash_point",
        "store_open_with_profile_failed_spill_leaves_wal_for_retry",
    },
    "webdav": {
        "distributed_locks_enforce_cas_fencing_across_replicas_and_restarts",
    },
}

# Ignored subprocess entry points and opt-in benchmarks are deliberately outside CI.
MANUAL = {
    "auth authz::denial_tests::denial_persistence_p99_budget",
    "filesystem::integration recovery::crash_worker",
    "gamja-gw-s3 integration_tests::denial_latency::gateway_deny_p99_during_100k_flood_within_5_percent",
    "pool block::approval::tests::block_approval_crash_child",
    "pool block::migration::tests::live_cow_crash_child",
    "pool block::migration::tests::target_import_window_crash_child",
    "pool block::tests::cow_peer_claim_crash_child",
    "pool block::tier::tests::cold_crash_child",
    "pool owner::files_approval::tests::mixed_approval_crash_child",
    "rdb::wave18c_k4_harness d5a_full_scan_timeout_unset_benchmark",
    "table engine::branch_search::tests::branch_search_1m_scale_property_200_queries",
    "transport::integration block_import::block_import_target",
}


def budgets(config):
    profiles = tomllib.loads(config)["profile"]
    if profiles["default"]["retries"] != 0 or "default-filter" in profiles["default"]:
        raise ValueError("default discovery must be exhaustive without retries")
    result = {}
    for name, cap in (("default", 60), ("fast", 90), ("durability", 60), ("e2e", 60), ("heavy", 300)):
        profile = profiles[name]
        timeout = profile["slow-timeout"]
        seconds = int(timeout["period"].removesuffix("s")) * timeout["terminate-after"]
        if (not re.fullmatch("[1-9][0-9]*s", timeout["period"]) or not 0 < seconds <= cap
                or set(timeout) != {"period", "terminate-after"} or profile.get("retries", 0) != 0
                or any("slow-timeout" in o or "retries" in o for o in profile.get("overrides", []))):
            raise ValueError(f"invalid {name} deadline or retry override")
        result[name] = seconds
    return result


def heavy_cases():
    expression = tomllib.loads(CONFIG.read_text())["profile"]["heavy"]["default-filter"]
    return {re.fullmatch(r"test\(=([\w:]+)\)", term.strip())[1] for term in expression.split("|")}


def cases(data):
    for binary, suite in data["rust-suites"].items():
        for name, case in suite["testcases"].items():
            yield f"{binary} {name}", case


def validate_inventory(discovered, selected, *, fast_only=False):
    heavy = heavy_cases()
    expected = set()
    for key, case in cases(discovered):
        if case["filter-match"]["status"] != "matches":
            continue
        nightly = key.split(" ", 1)[1] in heavy
        if case["ignored"] != (nightly or key in MANUAL):
            raise ValueError(f"unclassified or incorrectly ignored test {key}")
        if fast_only:
            binary, name = key.split(" ", 1)
            if name.split("::")[-1] in PR_DEFERRED.get(binary.split("::")[0], ()):
                continue
        if not case["ignored"]:
            expected.add(key)
    for binary, (full, small, index) in WITNESSES.items():
        suite = discovered["rust-suites"].get(binary)
        if (not fast_only or index == 0) and suite and suite["status"] == "listed":
            if full not in suite["testcases"] or full not in heavy or f"{binary} {small}" not in selected[index]:
                raise ValueError(f"missing full scale or PR witness in {binary}")
    seen = set()
    for group in selected:
        if seen & group:
            raise ValueError(f"duplicate tests {seen & group}")
        seen.update(group)
    if seen != expected:
        raise ValueError(f"uncovered or extra tests {seen ^ expected}")


def executed(path, budget=None):
    seen = set()
    for case in ET.parse(path).iter("testcase"):
        key = f"{case.attrib['classname']} {case.attrib['name']}"
        duration = float(case.attrib["time"])
        if not math.isfinite(duration) or duration < 0 or (budget and duration >= budget):
            raise ValueError(f"{key} duration={duration}s budget={budget}s")
        if any(case.find(tag) is not None for tag in ("skipped", "failure", "error")) or key in seen:
            raise ValueError(f"unexpected skipped or duplicate test {key}")
        seen.add(key)
    return seen


def check_heavy(ids):
    names = [key.split(" ", 1)[1] for key in ids]
    if len(names) != len(set(names)) or set(names) != heavy_cases():
        raise ValueError(f"nightly inventory mismatch {names}")
    print("Nightly coverage", sorted(ids))
