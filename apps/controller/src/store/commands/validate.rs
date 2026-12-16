use contracts::controller::AdminOpKind;
use model::Result;
use std::fmt;

use super::{
    domain::{CommandDomain, ControllerCommand},
    types::RejectedKind,
};

impl ControllerCommand {
    /// Validate stateless command invariants, returning a structured rejection reason on failure.
    pub(in crate::store) fn validate_payload(
        &self,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        match self.domain() {
            CommandDomain::Control => self.validate_control(),
            CommandDomain::Pki => self.validate_pki(),
            CommandDomain::Topology => self.validate_topology(),
            CommandDomain::Tables => self.validate_tables(),
            CommandDomain::Ops => self.validate_ops(),
            CommandDomain::Shield => self.validate_shield(),
        }
    }

    /// Public validation entrypoint returning `model::Result<()>`.
    pub fn validate(&self) -> Result<()> {
        self.validate_payload()
            .map_err(|(kind, message)| kind.into_error(message))
    }

    fn validate_control(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::Noop => Ok(()),
            Self::Deduplicated(inner) => {
                contracts::controller::validate_request_id(&inner.request_id)
                    .map_err(map_invalid_arg)?;
                if matches!(inner.command, Self::Deduplicated(_)) {
                    return Err(invalid_domain_arg(
                        "nested deduplicated command is disallowed",
                    ));
                }
                if inner
                    .reply_json
                    .as_ref()
                    .is_some_and(|reply| reply.len() > 64 * 1024)
                {
                    return Err(invalid_domain_arg("cached reply_json exceeds 64 KiB bound"));
                }
                inner.command.validate_payload()
            }
            Self::Batch { commands } => {
                for cmd in commands {
                    cmd.validate_payload()?;
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-control command")),
        }
    }

    fn validate_pki(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::RevokeCert(cmd) => {
                if cmd.issuer_ca_sha256_pin == [0; 32] {
                    return Err(invalid_domain_arg("issuer CA SHA-256 pin must be nonzero"));
                }
                if cmd.serial == 0 {
                    return Err(invalid_domain_arg("certificate serial must be nonzero"));
                }
                if cmd.fingerprint == [0; 16] {
                    return Err(invalid_domain_arg(
                        "certificate fingerprint must be nonzero",
                    ));
                }
                contracts::controller::validate_node_id(&cmd.node_id).map_err(map_invalid_arg)?;
                Ok(())
            }
            Self::RenewCert {
                source_cert: Some(src),
                ..
            } => {
                if src.serial == 0 || src.fingerprint == [0; 16] {
                    return Err(invalid_domain_arg(
                        "renew source certificate serial and fingerprint must be nonzero",
                    ));
                }
                contracts::controller::validate_node_id(&src.node_id).map_err(map_invalid_arg)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate_topology(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpdateErasurePolicy { update, .. } => {
                update.validate().map_err(map_invalid_arg)?;
            }
            Self::UpsertPlacementPolicy { policy, .. } => {
                policy.validate().map_err(map_invalid_arg)?;
            }
            Self::RestoreGroupQuorum(cmd) => {
                cmd.group_id.validate().map_err(map_invalid_arg)?;
                cmd.expected_leader.validate().map_err(map_invalid_arg)?;
                cmd.expected_term.validate().map_err(map_invalid_arg)?;
                if cmd.expected_members.is_empty()
                    || cmd.expected_members.len() > contracts::replication::MAX_REPLICAS_PER_GROUP
                {
                    return Err(invalid_domain_arg(
                        "restore_group_quorum expected_members count out of bounds",
                    ));
                }
                let mut seen = std::collections::HashSet::with_capacity(cmd.expected_members.len());
                for member in &cmd.expected_members {
                    member.validate().map_err(map_invalid_arg)?;
                    if !seen.insert(*member) {
                        return Err(invalid_domain_arg(
                            "restore_group_quorum expected_members contains duplicate replica_id",
                        ));
                    }
                }
                if !seen.contains(&cmd.expected_leader) {
                    return Err(invalid_domain_arg(
                        "restore_group_quorum expected_leader must be listed in expected_members",
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn validate_tables(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::TablePublication { step } => step.validate().map_err(map_invalid_arg),
            Self::CreateTable {
                schema,
                directory,
                replica_groups,
                ..
            } => {
                schema.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != schema.id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches table schema id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::BeginTableSplit { op } => op.validate().map_err(map_invalid_arg),
            Self::SealTableSplit {
                table_id, op_id, ..
            }
            | Self::AbortTableSplit { table_id, op_id }
            | Self::CompleteTableSplit { table_id, op_id } => {
                table_id.validate().map_err(map_invalid_arg)?;
                if *op_id == 0 {
                    return Err(invalid_domain_arg("table split op_id must be nonzero"));
                }
                Ok(())
            }
            Self::FlipPartitionDirectory {
                table_id,
                directory,
                replica_groups,
                ..
            } => {
                table_id.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != *table_id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches target table_id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::UpdateTableSchema {
                table_id, update, ..
            } => {
                table_id.validate().map_err(map_invalid_arg)?;
                match update {
                    contracts::table::TableSchemaUpdate::SetStreamSpecification(spec) => {
                        spec.validate().map_err(map_invalid_arg)
                    }
                }
            }
            Self::CompleteTableSchemaPublication {
                table_id,
                schema_version,
                expected_directory_epoch,
            } => {
                table_id.validate().map_err(map_invalid_arg)?;
                if *schema_version == 0 || *expected_directory_epoch == 0 {
                    return Err(invalid_domain_arg(
                        "complete_table_schema_publication requires nonzero schema_version and directory epoch",
                    ));
                }
                Ok(())
            }
            Self::DeleteTable { .. } => Ok(()),
            Self::CreatePlatformTable { record, .. } => record.validate().map_err(map_invalid_arg),
            Self::ReservePlatformTableIds { records, .. } => {
                validate_platform_table_id_batch(records).map_err(map_invalid_arg)
            }
            Self::CreateGenerationTable(cmd) => {
                cmd.schema.validate().map_err(map_invalid_arg)?;
                cmd.generation.validate().map_err(map_invalid_arg)?;
                cmd.directory.validate().map_err(map_invalid_arg)?;
                if cmd.directory.table_id != cmd.schema.id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches generation table schema id",
                    ));
                }
                for group in &cmd.replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::SwapTableGeneration {
                table_name,
                expected_old_table_id,
                new_table_id,
                ..
            } => {
                contracts::table::TableName::validate_str(table_name).map_err(map_invalid_arg)?;
                expected_old_table_id.validate().map_err(map_invalid_arg)?;
                new_table_id.validate().map_err(map_invalid_arg)?;
                if expected_old_table_id == new_table_id {
                    return Err(invalid_domain_arg(
                        "swap_table_generation requires distinct old and new table_ids",
                    ));
                }
                Ok(())
            }
            Self::DropBoundRagGeneration { policy_id, .. } => {
                contracts::auto_rag::validate_policy_id(policy_id).map_err(map_invalid_arg)
            }
            Self::DropGenerationTable { table_id, .. } => {
                table_id.validate().map_err(map_invalid_arg)
            }
            _ => Err(invalid_domain_arg("unexpected non-tables command")),
        }
    }

    fn validate_ops(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::RecordOutboxEvent { event, .. } => event.validate().map_err(map_invalid_arg),
            // Hook patches require the current registration. Apply validates
            // the resolved configuration before writing it.
            Self::UpsertHook { .. } => Ok(()),
            Self::UpsertTenantQuota { quota, .. } => quota.validate().map_err(map_invalid_arg),
            Self::UpsertIlmPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::UpsertSnapshotSchedule { schedule, .. } => {
                schedule.validate().map_err(map_invalid_arg)
            }
            Self::SetScrubIops { config, .. } => (AdminOpKind::AdjustScrubIops {
                target_node_id: config.target_node_id.clone(),
                iops_limit: config.iops_limit,
            })
            .validate()
            .map_err(map_invalid_arg),
            Self::SetRebalanceThrottle { config, .. } => (AdminOpKind::SetRebalanceThrottle {
                target: config.target.clone(),
                mbps: config.mbps,
            })
            .validate()
            .map_err(map_invalid_arg),
            _ => Ok(()),
        }
    }

    fn validate_shield(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpsertShieldPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::SealWormSnapshot { lock, .. } => lock.validate().map_err(map_invalid_arg),
            Self::DeleteWormSnapshot { .. } => Ok(()),
            Self::RestoreWormSnapshot(cmd) => {
                if cmd.target_scope.trim().is_empty() || cmd.reason.trim().is_empty() {
                    return Err(invalid_domain_arg(
                        "restore target_scope and reason must be non-empty",
                    ));
                }
                Ok(())
            }
            Self::QuarantinePrincipal { record, .. } => record.validate().map_err(map_invalid_arg),
            Self::UnquarantinePrincipal { principal_id, .. } => {
                if principal_id.trim().is_empty() {
                    return Err(invalid_domain_arg("principal_id must be non-empty"));
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-shield command")),
        }
    }
}

fn invalid_domain_arg(message: impl Into<String>) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, message.into())
}

fn map_invalid_arg(err: impl fmt::Display) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, err.to_string())
}

/// Bounded, duplicate-free batch of individually valid platform-table id bindings.
fn validate_platform_table_id_batch(
    records: &[contracts::table::PlatformTableIdRecord],
) -> model::Result<()> {
    use contracts::table::MAX_ENSURE_PLATFORM_TABLES;
    if records.is_empty() || records.len() > MAX_ENSURE_PLATFORM_TABLES {
        return Err(model::Error::InvalidArgument(
            format!(
                "platform table id batch must contain 1..={MAX_ENSURE_PLATFORM_TABLES} entries"
            )
            .into(),
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    let mut ids = std::collections::BTreeSet::new();
    for record in records {
        record.validate()?;
        if !names.insert(record.name()) || !ids.insert(record.table_id()) {
            return Err(model::Error::InvalidArgument(
                format!("duplicate platform table '{}' in id batch", record.name()).into(),
            ));
        }
    }
    Ok(())
}
