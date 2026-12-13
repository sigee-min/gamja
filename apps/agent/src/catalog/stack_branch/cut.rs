#![forbid(unsafe_code)]
//! Resolve member placement and persistable generations for one stack cut.

use super::{StackBranchService, registry::StackRow};
use contracts::{
    branch::AsOfPoint,
    branch_stack::{
        MemberService, MemberSpec, StackBranchError, StackBranchResult, StackMember, StackShardCut,
    },
    containers::Directory,
    table::TableName,
};
use model::{DatasetId, Error};
use std::collections::BTreeSet;

/// Resolved pre-flight placement and stable resource identity for a stack member.
pub(super) struct ResolvedMember {
    pub(super) shard_id: u32,
    pub(super) resource_id: String,
}

impl StackBranchService {
    pub(super) fn initial_shard_cuts(
        &self,
        point: AsOfPoint,
        ids: BTreeSet<u32>,
    ) -> StackBranchResult<(u64, Vec<StackShardCut>)> {
        let timestamp_ms = match point {
            AsOfPoint::Latest => 0,
            AsOfPoint::TimestampMs(timestamp_ms) => timestamp_ms,
            AsOfPoint::Generation(_) => {
                return Err(StackBranchError::InvalidArgument(
                    "stack branch requires AsOfPoint::Latest or AsOfPoint::TimestampMs".into(),
                ));
            }
        };
        let cuts = ids
            .into_iter()
            .map(|shard_id| {
                let base_generation = if point == AsOfPoint::Latest {
                    0
                } else {
                    self.healthy_shard_by_id(shard_id)
                        .map_err(StackBranchError::Internal)?
                        .branch_store()
                        .resolve_as_of(point)
                        .map_err(cut_error)?
                };
                Ok(StackShardCut {
                    latest: point == AsOfPoint::Latest,
                    proof: None,
                    shard_id,
                    anchored: false,
                    base_generation,
                    base_timestamp_ms: timestamp_ms,
                })
            })
            .collect::<StackBranchResult<_>>()?;
        Ok((timestamp_ms, cuts))
    }

    /// The Creating row owns these durable reservations, including across an interrupted sample.
    pub(super) fn capture_latest_cut(&self, row: &mut StackRow) -> StackBranchResult<()> {
        let mut stores = Vec::with_capacity(row.shard_cuts.len());
        for cut in &row.shard_cuts {
            let store = self
                .healthy_shard_by_id(cut.shard_id)
                .map_err(StackBranchError::Internal)?
                .branch_store();
            let (datasets, pin_non_dataset_members) = shard_pin_targets(row, cut.shard_id)?;
            let _admissions = datasets
                .iter()
                .map(|dataset| self.catalog.enter(*dataset))
                .collect::<model::Result<Vec<_>>>()
                .map_err(cut_error)?;
            store
                .reserve_stack_cut(
                    &row.stack.stack_id,
                    row.lease_epoch,
                    &datasets,
                    pin_non_dataset_members,
                )
                .map_err(cut_error)?;
            stores.push(store);
        }

        for _ in 0..3 {
            // An interrupted attempt and routed secondary reservations can leave
            // pending approvals, including on the shared journal on shard zero.
            for store in stores.iter().rev() {
                store.settle_stack_cut().map_err(cut_error)?;
            }
            let sample = || {
                stores
                    .iter()
                    .map(|store| store.sample_stack_cut(&row.stack.stack_id, row.lease_epoch))
                    .collect::<model::Result<Option<Vec<_>>>>()
                    .map_err(cut_error)
            };
            let Some(before) = sample()? else {
                continue;
            };
            // Each stable generation and approval watermark brackets this instant.
            let timestamp_ms = self.now_ms();
            if sample()?.as_ref() == Some(&before) {
                // Keep an interrupted attempt out of the registry, including compensation.
                // Shard zero goes first because it also orders routed secondary commits.
                let committed = stores
                    .iter()
                    .zip(&before)
                    .map(|(store, sample)| store.commit_stack_cut(sample, timestamp_ms))
                    .collect::<model::Result<Vec<_>>>();
                let cuts = match committed {
                    Ok(cuts) => cuts,
                    Err(Error::Conflict(_)) => continue,
                    Err(err) => return Err(cut_error(err)),
                };
                for ((store, cut), expected) in stores.iter().zip(&cuts).zip(&row.shard_cuts) {
                    if cut.shard_id != expected.shard_id {
                        return Err(cut_error(Error::Conflict("stack cut shard changed".into())));
                    }
                    store
                        .verify_stack_cut_publication(&row.stack.stack_id, cut, row.lease_epoch)
                        .map_err(cut_error)?;
                }
                row.shard_cuts = cuts;
                for member in &mut row.stack.members {
                    member.base_timestamp_ms = timestamp_ms;
                }
                row.stack.as_of_ms = timestamp_ms;
                return Ok(());
            }
        }
        Err(StackBranchError::Internal(
            "shards changed during stack cut capture".into(),
        ))
    }

    pub(super) fn validate_cut_vector(row: &StackRow) -> StackBranchResult<()> {
        let shards: BTreeSet<_> = row.stack.members.iter().map(|m| m.shard_id).collect();
        let epoch = row
            .shard_cuts
            .first()
            .and_then(|cut| cut.proof)
            .map(|p| p.sampling_epoch);
        if !shards
            .into_iter()
            .eq(row.shard_cuts.iter().map(|cut| cut.shard_id))
            || row.shard_cuts.iter().any(|cut| {
                cut.latest != epoch.is_some()
                    || cut.proof.map(|p| p.sampling_epoch) != epoch
                    || cut.base_generation == 0
                    || cut.base_timestamp_ms != row.stack.as_of_ms
            })
        {
            return Err(StackBranchError::Internal(
                "incomplete or inconsistent stack cut vector".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn resolve_existing_member(
        &self,
        spec: &MemberSpec,
    ) -> StackBranchResult<ResolvedMember> {
        match spec.service {
            MemberService::S3 => {
                let dataset = match self.catalog.bucket(&spec.resource) {
                    Ok(ds) => ds,
                    Err(Error::NotFound) => {
                        return Err(StackBranchError::MemberNotFound {
                            service: spec.service,
                            resource: spec.resource.clone(),
                        });
                    }
                    Err(err) => {
                        return Err(StackBranchError::Internal(format!(
                            "lookup bucket '{}': {err}",
                            spec.resource
                        )));
                    }
                };
                let shard = self
                    .branch_router
                    .router()
                    .shard_for_dataset_healthy(dataset)
                    .map_err(|e| StackBranchError::Internal(format!("bucket shard: {e}")))?;
                Ok(ResolvedMember {
                    shard_id: shard.shard_id,
                    resource_id: format!("dataset:{}", dataset.0),
                })
            }
            MemberService::Table | MemberService::Vector => {
                let table_name = TableName::parse(&spec.resource).map_err(|e| {
                    StackBranchError::InvalidArgument(format!(
                        "invalid table name '{}': {e}",
                        spec.resource
                    ))
                })?;
                let schema = match self.table_router.get_table_schema_by_name(&table_name) {
                    Ok(s) => s,
                    Err(Error::NotFound) => {
                        return Err(StackBranchError::MemberNotFound {
                            service: spec.service,
                            resource: spec.resource.clone(),
                        });
                    }
                    Err(err) => {
                        return Err(StackBranchError::Internal(format!(
                            "lookup table '{}': {err}",
                            spec.resource
                        )));
                    }
                };
                let shard = self
                    .branch_router
                    .router()
                    .shard_for_key_healthy(&schema.id.0.to_be_bytes())
                    .map_err(|e| StackBranchError::Internal(format!("table shard: {e}")))?;
                Ok(ResolvedMember {
                    shard_id: shard.shard_id,
                    resource_id: format!("table:{}", schema.id.0),
                })
            }
            other => Err(StackBranchError::UnsupportedService(other)),
        }
    }
}

fn cut_error(err: Error) -> StackBranchError {
    StackBranchError::Internal(format!("resolve stack cut: {err}"))
}

pub(super) fn shard_pin_targets(
    row: &StackRow,
    shard_id: u32,
) -> StackBranchResult<(Vec<DatasetId>, bool)> {
    let mut datasets = BTreeSet::new();
    let mut pin_non_dataset_members = false;
    for member in row
        .stack
        .members
        .iter()
        .filter(|member| member.shard_id == shard_id)
    {
        match member_dataset(member).map_err(StackBranchError::Internal)? {
            Some(dataset) => {
                datasets.insert(dataset);
            }
            None => pin_non_dataset_members = true,
        }
    }
    Ok((datasets.into_iter().collect(), pin_non_dataset_members))
}

pub(super) fn member_dataset(member: &StackMember) -> Result<Option<DatasetId>, String> {
    if member.service != MemberService::S3 {
        return Ok(None);
    }
    member
        .resource_id
        .strip_prefix("dataset:")
        .and_then(|id| id.parse().ok())
        .map(|id| Some(DatasetId(id)))
        .ok_or_else(|| format!("invalid dataset identity for member '{}'", member.resource))
}
