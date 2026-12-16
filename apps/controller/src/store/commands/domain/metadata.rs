//! Static single-source-of-truth metadata registry for all [`ControllerCommand`] variants.

use super::{CommandDomain, ControllerCommand};
use crate::audit::AuditInput;

/// Audit payload requirement for a [`ControllerCommand`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandAuditMode {
    /// Command carries no audit record.
    None,
    /// Command carries an optional `audit: Option<AuditInput>` field.
    Optional,
    /// Command always carries a required `audit: AuditInput` field.
    Required,
    /// Coalesced batch whose audit presence is delegated to its nested commands.
    Batch,
}

/// Static single-source-of-truth metadata entry for one [`ControllerCommand`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandMetadata {
    /// Exact snake_case Raft wire `cmd` tag name.
    pub cmd_name: &'static str,
    /// Logical ownership domain of this command.
    pub domain: CommandDomain,
    /// Audit payload classification for this command.
    pub audit_mode: CommandAuditMode,
}

macro_rules! register_controller_commands {
    (
        $(
            $domain:ident => {
                $( $variant:ident $( ($kind:ident) )? => ($cmd_name:literal, $audit:ident) ),* $(,)?
            }
        ),* $(,)?
    ) => {
        impl ControllerCommand {
            /// Complete static metadata table for all [`ControllerCommand`] variants.
            pub const METADATA: &'static [CommandMetadata] = &[
                $(
                    $(
                        CommandMetadata {
                            cmd_name: $cmd_name,
                            domain: CommandDomain::$domain,
                            audit_mode: register_controller_commands!(@audit_mode $audit),
                        },
                    )*
                )*
            ];

            /// Look up static metadata by the exact snake_case Raft wire `cmd` tag name.
            #[cfg(test)]
            pub fn metadata_by_name(cmd_name: &str) -> Option<CommandMetadata> {
                Self::METADATA
                    .iter()
                    .copied()
                    .find(|meta| meta.cmd_name == cmd_name)
            }

            /// Return the static `CommandMetadata` for this command.
            pub const fn metadata(&self) -> CommandMetadata {
                register_controller_commands!(
                    @match_meta self; []
                    $( $( ($domain, $variant $( ($kind) )?, $cmd_name, $audit), )* )*
                )
            }

            /// Return the logical [`CommandDomain`] that owns this command.
            pub const fn domain(&self) -> CommandDomain {
                self.metadata().domain
            }

            /// Return the exact snake_case Raft wire `cmd` tag name for this command.
            pub const fn cmd_name(&self) -> &'static str {
                self.metadata().cmd_name
            }

            /// Whether this command carries an audit record (or at least one audited sub-command).
            pub fn has_audit(&self) -> bool {
                register_controller_commands!(
                    @match_audit self; []
                    $( $( ($variant $( ($kind) )?, $audit), )* )*
                )
            }
        }
    };

    (@audit_mode none) => { CommandAuditMode::None };
    (@audit_mode optional) => { CommandAuditMode::Optional };
    (@audit_mode required) => { CommandAuditMode::Required };
    (@audit_mode batch) => { CommandAuditMode::Batch };
    (@audit_mode dedup) => { CommandAuditMode::Batch };

    (@build_match $target:expr; $( $pat:pat => $body:expr, )*) => {
        match $target {
            $( $pat => $body, )*
        }
    };

    (@match_meta $target:expr; [ $( $acc:tt )* ] ($domain:ident, $variant:ident (unit), $cmd_name:literal, $audit:ident), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_meta $target;
            [
                $( $acc )*
                Self::$variant => CommandMetadata {
                    cmd_name: $cmd_name,
                    domain: CommandDomain::$domain,
                    audit_mode: register_controller_commands!(@audit_mode $audit),
                },
            ]
            $( $rest )*
        )
    };
    (@match_meta $target:expr; [ $( $acc:tt )* ] ($domain:ident, $variant:ident (boxed), $cmd_name:literal, $audit:ident), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_meta $target;
            [
                $( $acc )*
                Self::$variant(_) => CommandMetadata {
                    cmd_name: $cmd_name,
                    domain: CommandDomain::$domain,
                    audit_mode: register_controller_commands!(@audit_mode $audit),
                },
            ]
            $( $rest )*
        )
    };
    (@match_meta $target:expr; [ $( $acc:tt )* ] ($domain:ident, $variant:ident, $cmd_name:literal, $audit:ident), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_meta $target;
            [
                $( $acc )*
                Self::$variant { .. } => CommandMetadata {
                    cmd_name: $cmd_name,
                    domain: CommandDomain::$domain,
                    audit_mode: register_controller_commands!(@audit_mode $audit),
                },
            ]
            $( $rest )*
        )
    };
    (@match_meta $target:expr; [ $( $acc:tt )* ]) => {
        register_controller_commands!(@build_match $target; $( $acc )*)
    };

    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident (unit), none), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant => false, ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident (boxed), required), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [
                $( $acc )*
                Self::$variant(payload) => {
                    let _: &AuditInput = &payload.audit;
                    true
                },
            ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident (boxed), optional), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant(payload) => payload.audit.is_some(), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, none), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { .. } => false, ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, required), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [
                $( $acc )*
                Self::$variant { audit, .. } => {
                    let _: &AuditInput = audit;
                    true
                },
            ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, optional), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { audit, .. } => audit.is_some(), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident, batch), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant { commands } => commands.iter().any(Self::has_audit), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ] ($variant:ident (boxed), dedup), $( $rest:tt )*) => {
        register_controller_commands!(
            @match_audit $target;
            [ $( $acc )* Self::$variant(payload) => payload.command.has_audit(), ]
            $( $rest )*
        )
    };
    (@match_audit $target:expr; [ $( $acc:tt )* ]) => {
        register_controller_commands!(@build_match $target; $( $acc )*)
    };
}

register_controller_commands! {
    Control => {
        Noop(unit) => ("noop", none),
        Deduplicated(boxed) => ("deduplicated", dedup),
        Batch => ("batch", batch),
    },
    Pki => {
        InitCa => ("init_ca", none),
        IssueJoinToken => ("issue_join_token", required),
        RevokeJoinToken => ("revoke_join_token", required),
        EnrollCert => ("enroll_cert", required),
        RenewCert => ("renew_cert", required),
        RevokeCert(boxed) => ("revoke_cert", required),
    },
    Topology => {
        UpsertAgent => ("upsert_agent", none),
        ClearAgentFence => ("clear_agent_fence", none),
        UpsertReplicaGroup => ("upsert_replica_group", none),
        AdminAuditAndState => ("admin_audit_and_state", required),
        CommitFailoverUpdate => ("commit_failover_update", optional),
        RestoreGroupQuorum(boxed) => ("restore_group_quorum", required),
        AdvanceClusterEpoch(boxed) => ("advance_cluster_epoch", required),
        RecordPromotionAudit(boxed) => ("record_promotion_audit", required),
        UpdateErasurePolicy => ("update_erasure_policy", required),
        UpsertPlacementPolicy => ("upsert_placement_policy", required),
        SetAgentsState => ("set_agents_state", optional),
    },
    Tables => {
        TablePublication => ("table_publication", none),
        CreateTable => ("create_table", optional),
        UpdateTableSchema => ("update_table_schema", none),
        CompleteTableSchemaPublication => ("complete_table_schema_publication", none),
        DeleteTable => ("delete_table", optional),
        BeginTableSplit => ("begin_table_split", none),
        SealTableSplit => ("seal_table_split", none),
        AbortTableSplit => ("abort_table_split", none),
        CompleteTableSplit => ("complete_table_split", none),
        FlipPartitionDirectory => ("flip_partition_directory", optional),
        CreatePlatformTable => ("create_platform_table", optional),
        ReservePlatformTableIds => ("reserve_platform_table_ids", optional),
        CreateGenerationTable(boxed) => ("create_generation_table", optional),
        SwapTableGeneration => ("swap_table_generation", optional),
        DropBoundRagGeneration => ("drop_bound_rag_generation", required),
        DropGenerationTable => ("drop_generation_table", optional),
    },
    Ops => {
        RecordOutboxEvent => ("record_outbox_event", none),
        PinHookBatch => ("pin_hook_batch", none),
        SetOutboxDispatchCursor => ("set_outbox_dispatch_cursor", none),
        UpsertHook => ("upsert_hook", required),
        DeleteHook => ("delete_hook", required),
        CompleteHookTarget => ("complete_hook_target", none),
        UpsertHookDlq => ("upsert_hook_dlq", none),
        RemoveHookDlq => ("remove_hook_dlq", none),
        UpsertTenantQuota => ("upsert_tenant_quota", required),
        UpsertIlmPolicy => ("upsert_ilm_policy", required),
        UpsertSnapshotSchedule => ("upsert_snapshot_schedule", required),
        UpdateFeatureGate => ("update_feature_gate", required),
        UpsertExternalAuth => ("upsert_external_auth", required),
        RotateScimToken(boxed) => ("rotate_scim_token", required),
        SetScrubIops => ("set_scrub_iops", required),
        SetRebalanceThrottle => ("set_rebalance_throttle", required),
    },
    Shield => {
        UpsertShieldPolicy => ("upsert_shield_policy", required),
        SealWormSnapshot => ("seal_worm_snapshot", required),
        DeleteWormSnapshot => ("delete_worm_snapshot", required),
        RestoreWormSnapshot(boxed) => ("restore_worm_snapshot", required),
        QuarantinePrincipal => ("quarantine_principal", required),
        UnquarantinePrincipal => ("unquarantine_principal", required),
    },
}
