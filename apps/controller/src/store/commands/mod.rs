mod domain;
mod types;
mod validate;

pub use domain::{
    CommandDomain, ControllerCommand, TableSchemaPublication, TableSplitOp, TableSplitPhase,
};
pub use types::{
    AdvanceClusterEpochCmd, AgentRoleUpdate, ApplyOutcome, ClientDedupRecord,
    CreateGenerationTableCmd, DeduplicatedCommand, RaftMeta, RecordPromotionAuditCmd, RejectedKind,
    RenewSourceCert, RestoreGroupQuorumCmd, RestoreWormSnapshotCmd, RevokeCertCmd,
    RotateScimTokenCmd, StoredExternalAuthConfig, StoredGenerationTable,
};

#[cfg(test)]
mod tests {
    use super::{
        domain::{CommandAuditMode, CommandMetadata},
        *,
    };
    use crate::audit::AuditInput;
    use contracts::controller::PeerRole;
    use std::collections::HashSet;

    fn test_audit(action: &str) -> AuditInput {
        AuditInput {
            timestamp_ms: 1_700_000_000_000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: action.into(),
            target: "target-1".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test audit".into(),
        }
    }

    #[test]
    fn command_domains_serde_wire_format_and_validation() {
        let audit = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
        let samples = [
            (CommandDomain::Control, "noop", r#"{"cmd":"noop"}"#.to_owned()),
            (CommandDomain::Control, "batch", r#"{"cmd":"batch","commands":[{"cmd":"noop"},{"cmd":"pin_hook_batch","first":999}]}"#.into()),
            (CommandDomain::Pki, "init_ca", r#"{"cmd":"init_ca","root":{"cluster_id":"c1","root_cert_pem":"pem","root_key_pkcs8_der":[1,2,3],"ski":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],"ca_sha256_pin":[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],"next_serial":1}}"#.into()),
            (CommandDomain::Topology, "set_agents_state", format!(r#"{{"cmd":"set_agents_state","updates":[["01010101010101010101010101010101","maintenance"]],"audit":{audit}}}"#)),
            (CommandDomain::Topology, "upsert_placement_policy", format!(r#"{{"cmd":"upsert_placement_policy","policy":{{"policy_id":"default","erasure_policy":"auto","tier1_replicas":null,"failure_domain":null,"required_zone":null,"preferred_media_class":null,"single_node_disk_ec":false,"updated_at_ms":0}},"audit":{audit}}}"#)),
            (CommandDomain::Tables, "create_table", format!(r#"{{"cmd":"create_table","schema":{{"id":42,"name":"docs","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}},"directory":{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":null,"group_id":"09090909090909090909090909090909","epoch":1}}]}},"replica_groups":[],"audit":{audit}}}"#)),
            (CommandDomain::Tables, "delete_table", r#"{"cmd":"delete_table","table_name":"docs"}"#.into()),
            (CommandDomain::Ops, "record_outbox_event", r#"{"cmd":"record_outbox_event","event":{"specversion":"1.0","id":"e1","source":"ctrl/a","type":"io.gamja.ops.test","time_ms":1700000000000,"subject":"s","severity":"info","data":{"ok":true}},"created_at_ms":1700000000000}"#.into()),
            (CommandDomain::Ops, "set_scrub_iops", format!(r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"n1","iops_limit":500,"updated_at_ms":1000}},"audit":{audit}}}"#)),
            (CommandDomain::Shield, "upsert_shield_policy", format!(r#"{{"cmd":"upsert_shield_policy","expected_policy_revision":0,"policy":{{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":60,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":[],"exempt_buckets":[]}},"audit":{audit}}}"#)),
        ];

        let mut seen = HashSet::new();
        for (dom, tag, raw) in samples {
            seen.insert(dom);
            let cmd: ControllerCommand = serde_json::from_str(&raw).expect(tag);
            assert!(
                cmd.domain() == dom && cmd.cmd_name() == tag && cmd.validate().is_ok(),
                "{tag}"
            );
            let enc = serde_json::to_vec(&cmd).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&enc).unwrap();
            assert_eq!(v["cmd"].as_str(), Some(tag));
            assert_eq!(
                serde_json::from_slice::<ControllerCommand>(&enc).unwrap(),
                cmd
            );
        }
        assert!(CommandDomain::ALL.iter().all(|d| seen.contains(d)));

        let noop: ControllerCommand = serde_json::from_str(r#"{"cmd":"noop"}"#).unwrap();
        assert!(noop == ControllerCommand::Noop && !noop.has_audit());
        let del: ControllerCommand =
            serde_json::from_str(r#"{"cmd":"delete_table","table_name":"users"}"#).unwrap();
        assert_eq!(
            del,
            ControllerCommand::DeleteTable {
                table_name: "users".into(),
                audit: None
            }
        );
        assert!(
            serde_json::from_str::<ControllerCommand>(
                r#"{"cmd":"pin_hook_batch","first":1,"unexpected":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ControllerCommand>(r#"{"cmd":"gc_expired_state","now_ms":1}"#)
                .is_err()
        );

        let bad_sh = ControllerCommand::UnquarantinePrincipal {
            principal_id: "   ".into(),
            now_ms: 10,
            audit: Box::new(test_audit("uq")),
        };
        assert!(matches!(
            bad_sh.validate_payload(),
            Err((RejectedKind::InvalidArgument, _))
        ));
        let batch = ControllerCommand::Batch {
            commands: vec![ControllerCommand::Noop, bad_sh],
        };
        assert!(batch.has_audit() && batch.validate().is_err());
    }

    #[test]
    fn metadata_registry_exhaustively_covers_all_variants_and_wire_tags() {
        let audit = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
        let id16 = "01010101010101010101010101010101";
        let arr16 = "[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1]";
        let arr20 = "[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]";
        let arr32 = "[5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5]";
        let grp = format!(
            r#"{{"group_id":"{id16}","leader_replica":"{id16}","term":1,"members":["{id16}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}"#
        );
        let cert = format!(
            r#"{{"serial":1,"fingerprint":{arr16},"role":"agent","node_id":"n1","dns_names":[],"ip_addrs":[],"issued_at_ms":1,"expires_at_ms":2,"pubkey_sha256":{arr32},"revoked":false}}"#
        );
        let schema = r#"{"id":42,"name":"docs","ownership":"User","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}"#;
        let dir = format!(
            r#"{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":null,"group_id":"{id16}","epoch":1}}]}}"#
        );
        let cloud_evt = r#"{"specversion":"1.0","id":"e1","source":"ctrl/a","type":"io.gamja.ops.test","time_ms":1700000000000,"subject":"s","severity":"info","data":{"ok":true}}"#;

        let agent = format!(
            r#"{{"replica_id":"{id16}","pool_id":"p1","node_id":"n1","rack":"r1","rpc_addr":"127.0.0.1:7001","role":"standalone","node_state":"active","labels":{{}},"last_heartbeat_ms":1,"last_status":null}}"#
        );
        let all_raw_commands: Vec<String> = vec![
            // Control (3)
            r#"{"cmd":"noop"}"#.into(),
            r#"{"cmd":"deduplicated","request_id":"req-1","command":{"cmd":"noop"}}"#.into(),
            r#"{"cmd":"batch","commands":[]}"#.into(),
            // Pki (6)
            format!(
                r#"{{"cmd":"init_ca","root":{{"cluster_id":"c1","root_cert_pem":"pem","root_key_pkcs8_der":[1,2,3],"ski":{arr20},"ca_sha256_pin":{arr32},"next_serial":1}}}}"#
            ),
            format!(
                r#"{{"cmd":"issue_join_token","record":{{"token_id":"{id16}","secret_hash":{arr32},"role":"agent","node_hint":"n1","created_by":"admin","created_at_ms":1,"expires_at_ms":2,"max_uses":1,"used_count":0,"revoked":false}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"revoke_join_token","token_id":{arr16},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"enroll_cert","token_id":{arr16},"now_ms":1,"cert_record":{cert},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"renew_cert","cert_record":{cert},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"revoke_cert","issuer_ca_sha256_pin":{arr32},"serial":1,"role":"agent","node_id":"n1","fingerprint":{arr16},"audit":{audit}}}"#
            ),
            // Topology (11)
            format!(r#"{{"cmd":"upsert_agent","record":{agent}}}"#),
            format!(r#"{{"cmd":"clear_agent_fence","record":{agent}}}"#),
            format!(r#"{{"cmd":"upsert_replica_group","record":{grp}}}"#),
            format!(r#"{{"cmd":"admin_audit_and_state","audit":{audit}}}"#),
            r#"{"cmd":"commit_failover_update","agent_updates":[]}"#.into(),
            format!(
                r#"{{"cmd":"restore_group_quorum","group_id":"{id16}","expected_term":1,"expected_leader":"{id16}","expected_members":["{id16}"],"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"advance_cluster_epoch","failed_agents":[],"reason":"test","now_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"record_promotion_audit","epoch":1,"promotions":[],"reported_at_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_placement_policy","policy":{{"policy_id":"default","erasure_policy":"auto","tier1_replicas":null,"failure_domain":null,"required_zone":null,"preferred_media_class":null,"single_node_disk_ec":false,"updated_at_ms":0}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"update_erasure_policy","update":{{"policy_id":"default","erasure_policy":"auto"}},"audit":{audit}}}"#
            ),
            r#"{"cmd":"set_agents_state","updates":[]}"#.into(),
            // Tables (15)
            format!(r#"{{"cmd":"table_publication","step":{{"Activate":{{"id":42,"digest":{arr32}}}}}}}"#),
            format!(r#"{{"cmd":"create_table","schema":{schema},"directory":{dir},"replica_groups":[]}}"#),
            r#"{"cmd":"update_table_schema","table_id":42,"expected_schema_version":0,"update":{"SetStreamSpecification":{"enabled":true,"view_type":"NEW_IMAGE","label_ms":1700000000000}}}"#.into(),
            r#"{"cmd":"complete_table_schema_publication","table_id":42,"schema_version":1,"expected_directory_epoch":1}"#.into(),
            r#"{"cmd":"delete_table","table_name":"docs"}"#.into(),
            format!(
                r#"{{"cmd":"flip_partition_directory","table_id":42,"expected_epoch":1,"directory":{dir},"replica_groups":[]}}"#
            ),
            // Ops (16)
            format!(r#"{{"cmd":"record_outbox_event","event":{cloud_evt},"created_at_ms":1}}"#),
            r#"{"cmd":"pin_hook_batch","first":1}"#.into(),
            r#"{"cmd":"set_outbox_dispatch_cursor","seq":1}"#.into(),
            format!(
                r#"{{"cmd":"upsert_hook","hook":{{"id":"h1","name":"n","url":"https://example.com/hook"}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"delete_hook","hook_id":"h1","audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"upsert_hook_dlq","entry":{{"incarnation":1,"entry_id":"d1","hook_id":"h1","event":{cloud_evt},"attempts":1,"last_error":"err","last_http_status":500,"failed_at_ms":1}}}}"#
            ),
            r#"{"cmd":"complete_hook_target","target":{"seq":1,"hook_id":"h1","incarnation":1,"source":"ctrl"},"entry":null}"#.into(),
            r#"{"cmd":"remove_hook_dlq","entry_id":"d1"}"#.into(),
            format!(
                r#"{{"cmd":"upsert_tenant_quota","quota":{{"tenant_id":"t1","soft_bytes":512,"hard_bytes":1024,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_ilm_policy","policy":{{"policy_id":"ilm1","dataset":"b1","rules":[],"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"upsert_snapshot_schedule","schedule":{{"schedule_id":"s1","dataset":"b1","interval_secs":3600,"keep_last":7,"max_age_secs":86400,"enabled":true,"last_run_ms":null}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"update_feature_gate","gate":{{"min_node_version":"1.0.0","supported_features":[],"active_features":[]}},"audit":{audit}}}"#
            ),
            format!(r#"{{"cmd":"upsert_external_auth","config":{{"expected_revision":0,"change":{{"scim":{{"enabled":true}}}}}},"audit":{audit}}}"#),
            format!(
                r#"{{"cmd":"rotate_scim_token","token_hash":"h","token_masked":"m","updated_at_ms":1,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"n1","iops_limit":500,"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"set_rebalance_throttle","config":{{"target":"cluster","mbps":100,"updated_at_ms":1}},"audit":{audit}}}"#
            ),
            // Shield (6)
            format!(
                r#"{{"cmd":"upsert_shield_policy","expected_policy_revision":0,"policy":{{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":60,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":[],"exempt_buckets":[]}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"seal_worm_snapshot","lock":{{"lock_id":"w1","scope":"bucket:b","snapshot_id":"s1","base_generation":1,"sealed_at_ms":1,"retain_until_ms":2,"sealed_by":"admin","principal_id":"u1","reason":"r"}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"delete_worm_snapshot","lock_id":"w1","now_ms":2,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"restore_worm_snapshot","lock_id":"w1","target_scope":"bucket:b","target_generation":1,"reason":"r","now_ms":2,"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"quarantine_principal","record":{{"principal_id":"u1","reason":"r","incident_id":"i1","worm_lock_id":null,"quarantined_at_ms":1,"quarantined_by":"admin"}},"audit":{audit}}}"#
            ),
            format!(
                r#"{{"cmd":"unquarantine_principal","principal_id":"u1","now_ms":2,"audit":{audit}}}"#
            ),
            r#"{"cmd":"begin_table_split","op":{"op_id":1,"owner_token":1,"table_id":1,"expected_epoch":1,"expected_schema_version":0,"source_partition":{"id":1,"table_id":1,"start_key":[],"end_key":null,"group_id":"01010101010101010101010101010101","epoch":1},"source_group":{"group_id":"01010101010101010101010101010101","leader_replica":"01010101010101010101010101010101","term":1,"members":["01010101010101010101010101010101"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false},"split_key":[109],"new_partition_id":2,"target_group":{"group_id":"02020202020202020202020202020202","leader_replica":"02020202020202020202020202020202","term":1,"members":["02020202020202020202020202020202"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false},"phase":"Preparing","started_at_ms":1}}"#.into(),
            r#"{"cmd":"seal_table_split","table_id":1,"op_id":1,"groups":[{"group_id":"01010101010101010101010101010101","leader_replica":"01010101010101010101010101010101","term":1,"members":["01010101010101010101010101010101"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false},{"group_id":"02020202020202020202020202020202","leader_replica":"02020202020202020202020202020202","term":1,"members":["02020202020202020202020202020202"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false}]}"#.into(),
            r#"{"cmd":"abort_table_split","table_id":1,"op_id":1}"#.into(),
            r#"{"cmd":"complete_table_split","table_id":1,"op_id":1}"#.into(),
            r#"{"cmd":"create_platform_table","expected_revision":1,"record":{"version":"1","name":"_gamja.sqs.queues","table_id":4,"service":"sqs","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null}}}"#.into(),
            r#"{"cmd":"reserve_platform_table_ids","records":[{"version":"1","name":"_gamja.sqs.queues","table_id":4,"service":"sqs","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null}}]}"#.into(),
            format!(
                r#"{{"cmd":"create_generation_table","schema":{schema},"generation":{{"n":1,"provider_fingerprint":"fp-1"}},"directory":{dir},"replica_groups":[]}}"#
            ),
            r#"{"cmd":"swap_table_generation","table_name":"docs","expected_old_table_id":42,"new_table_id":43}"#.into(),
            format!(r#"{{"cmd":"drop_bound_rag_generation","policy_id":"bucket.docs","generation":1,"audit":{audit}}}"#),
            r#"{"cmd":"drop_generation_table","table_id":42}"#.into(),
        ];

        assert_eq!(ControllerCommand::METADATA.len(), 58);
        assert_eq!(all_raw_commands.len(), ControllerCommand::METADATA.len());

        let mut seen_names = HashSet::new();
        let mut seen_domains = HashSet::new();
        for raw in &all_raw_commands {
            let cmd: ControllerCommand =
                serde_json::from_str(raw).unwrap_or_else(|e| panic!("failed to parse {raw}: {e}"));
            let meta: CommandMetadata = cmd.metadata();
            assert!(
                seen_names.insert(meta.cmd_name),
                "duplicate cmd_name {}",
                meta.cmd_name
            );
            seen_domains.insert(meta.domain);
            assert_eq!(cmd.cmd_name(), meta.cmd_name);
            assert_eq!(cmd.domain(), meta.domain);
            assert_eq!(
                ControllerCommand::metadata_by_name(meta.cmd_name),
                Some(meta)
            );

            let value = serde_json::to_value(&cmd).unwrap();
            let mut incomplete = value.clone();
            let (parent, field) = match meta.cmd_name {
                "commit_failover_update" => (&mut incomplete, "agent_updates"),
                "begin_table_split" => (&mut incomplete["op"], "expected_schema_version"),
                "create_table" | "flip_partition_directory" | "create_generation_table" => {
                    (&mut incomplete, "replica_groups")
                }
                _ => (&mut incomplete, "cmd"),
            };
            assert!(parent.as_object_mut().unwrap().remove(field).is_some());
            assert!(
                serde_json::from_value::<ControllerCommand>(incomplete).is_err(),
                "{field} in {}",
                meta.cmd_name
            );
            assert_eq!(
                value["cmd"].as_str(),
                Some(meta.cmd_name),
                "serde wire tag mismatch for {}",
                meta.cmd_name
            );
            assert_eq!(
                serde_json::from_value::<ControllerCommand>(value).unwrap(),
                cmd
            );

            match meta.audit_mode {
                CommandAuditMode::None | CommandAuditMode::Optional | CommandAuditMode::Batch => {
                    assert!(!cmd.has_audit(), "expected no audit for {}", meta.cmd_name);
                }
                CommandAuditMode::Required => {
                    assert!(cmd.has_audit(), "expected audit for {}", meta.cmd_name);
                }
            }
        }

        // Verify exact 1-to-1 match between METADATA table and every parsed variant.
        let metadata_names: HashSet<&str> = ControllerCommand::METADATA
            .iter()
            .map(|m| m.cmd_name)
            .collect();
        assert_eq!(metadata_names.len(), ControllerCommand::METADATA.len());
        assert_eq!(seen_names, metadata_names);
        assert!(CommandDomain::ALL.iter().all(|d| seen_domains.contains(d)));
        assert_eq!(ControllerCommand::metadata_by_name("unknown_cmd"), None);

        // Verify optional-audit variants flip `has_audit()` to true when `audit: Some(...)`.
        let optional_with_audit = [
            ControllerCommand::CommitFailoverUpdate {
                group_update: None,
                agent_updates: Vec::new(),
                audit: Some(Box::new(test_audit("failover"))),
            },
            ControllerCommand::SetAgentsState {
                updates: Vec::new(),
                audit: Some(Box::new(test_audit("state"))),
            },
            ControllerCommand::DeleteTable {
                table_name: "docs".into(),
                audit: Some(Box::new(test_audit("del"))),
            },
        ];
        for cmd in optional_with_audit {
            assert_eq!(cmd.metadata().audit_mode, CommandAuditMode::Optional);
            assert!(cmd.has_audit());
        }
        let audited_batch = ControllerCommand::Batch {
            commands: vec![
                ControllerCommand::Noop,
                ControllerCommand::DeleteHook {
                    hook_id: "h1".into(),
                    audit: Box::new(test_audit("del_hook")),
                },
            ],
        };
        assert_eq!(audited_batch.metadata().audit_mode, CommandAuditMode::Batch);
        assert!(audited_batch.has_audit());
    }

    #[test]
    fn controller_command_stack_footprint_and_boxed_wire_compat() {
        // Pre-box footprint was 480 bytes; keep it within a single 64-byte cache line.
        assert!(
            std::mem::size_of::<ControllerCommand>() <= 64,
            "ControllerCommand grew to {} bytes (budget <= 64 bytes)",
            std::mem::size_of::<ControllerCommand>()
        );

        let audit_json = r#"{"timestamp_ms":1700000000000,"actor":"admin","actor_role":"cli_admin","action":"a","target":"t","outcome":"ok","detail":"d"}"#;
        let id16 = "01010101010101010101010101010101";
        let boxed_golden_cases = [
            format!(
                r#"{{"cmd":"restore_group_quorum","group_id":"{id16}","expected_term":2,"expected_leader":"{id16}","expected_members":["{id16}"],"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"advance_cluster_epoch","failed_agents":[],"reason":"timeout","now_ms":10,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"record_promotion_audit","epoch":2,"promotions":[],"reported_at_ms":20,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"rotate_scim_token","token_hash":"abcd","token_masked":"****abcd","updated_at_ms":30,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"restore_worm_snapshot","lock_id":"w1","target_scope":"bucket:b","target_generation":9,"reason":"approved","now_ms":50,"audit":{audit_json}}}"#
            ),
            format!(
                r#"{{"cmd":"create_generation_table","schema":{{"id":42,"name":"docs","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"stream_specification":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"schema_version":0}},"generation":{{"n":1,"provider_fingerprint":"fp-1"}},"directory":{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":null,"group_id":"{id16}","epoch":1}}]}},"replica_groups":[],"audit":{audit_json}}}"#
            ),
        ];

        for raw in boxed_golden_cases {
            let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let parsed: ControllerCommand = serde_json::from_str(&raw).unwrap();
            let reencoded = serde_json::to_value(&parsed).unwrap();
            assert_eq!(reencoded, expected, "wire JSON drift for {raw}");

            // Every boxed payload struct must still enforce `deny_unknown_fields`.
            let mut with_extra = expected.clone();
            with_extra
                .as_object_mut()
                .unwrap()
                .insert("unexpected_field".into(), serde_json::json!(true));
            assert!(
                serde_json::from_value::<ControllerCommand>(with_extra).is_err(),
                "expected deny_unknown_fields rejection for {raw}"
            );
        }

        // Verify unified StoredExternalAuthConfig + HookUpsertRequest preserve secret persistence & Debug redaction.
        let hook_cmd: ControllerCommand = serde_json::from_str(&format!(
            r#"{{"cmd":"upsert_hook","hook":{{"id":"h1","name":"n","url":"https://example.com/hook","secret":"whsec_super_secret_1234"}},"audit":{audit_json}}}"#
        ))
        .unwrap();
        assert!(!format!("{hook_cmd:?}").contains("whsec_super_secret_1234"));
        let hook_wire = serde_json::to_string(&hook_cmd).unwrap();
        assert!(hook_wire.contains("whsec_super_secret_1234"));
        assert_eq!(
            serde_json::from_str::<ControllerCommand>(&hook_wire).unwrap(),
            hook_cmd
        );

        let auth_cmd: ControllerCommand = serde_json::from_str(&format!(
            r#"{{"cmd":"upsert_external_auth","config":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"issuer_url":"https://idp.example.com","client_id":"cid","client_secret":"oidc_super_secret_9876"}}}}}},"audit":{audit_json}}}"#
        ))
        .unwrap();
        assert!(!format!("{auth_cmd:?}").contains("oidc_super_secret_9876"));
        let auth_wire = serde_json::to_string(&auth_cmd).unwrap();
        assert!(auth_wire.contains("oidc_super_secret_9876"));
        assert_eq!(
            serde_json::from_str::<ControllerCommand>(&auth_wire).unwrap(),
            auth_cmd
        );
    }

    #[test]
    fn restore_group_quorum_validation_rejects_malformed_predicates() {
        let gid = contracts::replication::ReplicaGroupId([1; 16]);
        let r1 = contracts::replication::ReplicaId([1; 16]);
        let r2 = contracts::replication::ReplicaId([2; 16]);
        let valid = ControllerCommand::RestoreGroupQuorum(Box::new(RestoreGroupQuorumCmd {
            group_id: gid,
            expected_term: contracts::replication::AuthorityTerm(2),
            expected_leader: r1,
            expected_members: vec![r1, r2],
            audit: test_audit("restore"),
        }));
        assert!(valid.validate().is_ok());

        let invalid_cases = [
            // Empty membership
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: contracts::replication::AuthorityTerm(2),
                expected_leader: r1,
                expected_members: vec![],
                audit: test_audit("restore"),
            },
            // Duplicate member
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: contracts::replication::AuthorityTerm(2),
                expected_leader: r1,
                expected_members: vec![r1, r1],
                audit: test_audit("restore"),
            },
            // Leader not in membership
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: contracts::replication::AuthorityTerm(2),
                expected_leader: r2,
                expected_members: vec![r1],
                audit: test_audit("restore"),
            },
            // Zero term
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: contracts::replication::AuthorityTerm(0),
                expected_leader: r1,
                expected_members: vec![r1, r2],
                audit: test_audit("restore"),
            },
        ];
        for bad in invalid_cases {
            assert!(
                ControllerCommand::RestoreGroupQuorum(Box::new(bad))
                    .validate()
                    .is_err()
            );
        }
    }
}
