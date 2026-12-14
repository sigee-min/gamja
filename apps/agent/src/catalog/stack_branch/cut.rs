#![forbid(unsafe_code)]
//! Resolve member placement and persistable generations for one stack cut.

use super::{StackBranchService, registry::StackRow};
use contracts::{
    branch::AsOfPoint,
    branch_stack::{
        MemberService, MemberSpec, StackBranchError, StackBranchResult, StackMember, StackShardCut,
    },
    containers::Directory,
    table::{TableId, TableName},
};
use model::{DatasetId, Error};
use std::collections::{BTreeSet, HashMap};

/// The registry is the only text boundary for pin identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResourceId {
    Dataset(DatasetId),
    Table(TableId),
    Database(u32),
}

impl ResourceId {
    pub(super) fn dataset(self) -> Option<DatasetId> {
        match self {
            Self::Dataset(id) => Some(id),
            Self::Table(_) | Self::Database(_) => None,
        }
    }

    fn decode(service: MemberService, text: &str) -> StackBranchResult<Self> {
        let invalid = || StackBranchError::Internal(format!("invalid {service} identity"));
        let parse = |prefix: &str| text.strip_prefix(prefix).ok_or_else(invalid);
        let id = match service {
            MemberService::S3 => Self::Dataset(DatasetId(
                parse("dataset:")?.parse().map_err(|_| invalid())?,
            )),
            MemberService::Table | MemberService::Vector => {
                Self::Table(TableId(parse("table:")?.parse().map_err(|_| invalid())?))
            }
            MemberService::Rdb => {
                Self::Database(parse("database:")?.parse().map_err(|_| invalid())?)
            }
            MemberService::Kv => return Err(StackBranchError::UnsupportedService(service)),
        };
        if id.to_string() != text {
            return Err(invalid());
        }
        Ok(id)
    }
}

impl std::fmt::Display for ResourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dataset(id) => write!(f, "dataset:{}", id.0),
            Self::Table(id) => write!(f, "table:{}", id.0),
            Self::Database(id) => write!(f, "database:{id}"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ResolvedMember {
    pub(super) shard_id: u32,
    pub(super) resource_id: ResourceId,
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
                        .map_err(|err| match err {
                            Error::NotFound => StackBranchError::InvalidArgument(format!(
                                "stack history unavailable at timestamp {timestamp_ms} on shard {shard_id}"
                            )),
                            other => cut_error(other),
                        })?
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
        for (cut, targets) in row.shard_cuts.iter().zip(&row.index.targets) {
            let store = self
                .healthy_shard_by_id(cut.shard_id)
                .map_err(StackBranchError::Internal)?
                .branch_store();
            let datasets = &targets.datasets;
            let _admissions = datasets
                .iter()
                .map(|dataset| self.catalog.enter(*dataset))
                .collect::<model::Result<Vec<_>>>()
                .map_err(cut_error)?;
            store
                .reserve_stack_cut(
                    &row.stack.stack_id,
                    row.lease_epoch,
                    datasets,
                    targets.non_dataset,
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
            // SQL history uses commit sequences. Capture them inside the
            // same double collect, before any member clone can advance main.
            for member in &mut row.stack.members {
                if member.service == MemberService::Rdb {
                    let store = self
                        .healthy_shard_by_id(member.shard_id)
                        .map_err(StackBranchError::Internal)?
                        .store_id();
                    member.base_generation = self
                        .branch_router
                        .database_port(&Default::default())
                        .and_then(|db| db.stack_sequence(&member.resource, store))
                        .map_err(cut_error)?;
                }
            }
            let timestamp_ms = self.now_ms();
            if sample()?.as_ref() == Some(&before) {
                // Keep an interrupted attempt out of the registry, including compensation.
                // Shard zero goes first because it also orders routed secondary commits.
                // First writes can advance each standalone shard’s generation.
                // Visit every reservation on conflict so one cold shard cannot
                // consume a whole attempt. Never publish a partial vector.
                let mut cuts = Vec::with_capacity(stores.len());
                for (store, sample) in stores.iter().zip(&before) {
                    match store.commit_stack_cut(sample, timestamp_ms) {
                        Ok(cut) => cuts.push(cut),
                        Err(Error::Conflict(_)) => continue,
                        Err(err) => return Err(cut_error(err)),
                    }
                }
                if cuts.len() != stores.len() {
                    continue;
                }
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
                    resource_id: ResourceId::Dataset(dataset),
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
                    resource_id: ResourceId::Table(schema.id),
                })
            }
            MemberService::Rdb => {
                let (oid, id) = self
                    .branch_router
                    .database_port(&Default::default())
                    .and_then(|db| db.stack_identity(&spec.resource))
                    .map_err(cut_error)?;
                let shard = self
                    .branch_router
                    .router()
                    .shards()
                    .iter()
                    .find(|s| s.store_id() == id)
                    .cloned()
                    .ok_or_else(|| StackBranchError::Internal("database not mounted".into()))?;
                Ok(ResolvedMember {
                    shard_id: shard.shard_id,
                    resource_id: ResourceId::Database(oid),
                })
            }
            MemberService::Kv => Err(StackBranchError::UnsupportedService(spec.service)),
        }
    }
}

fn cut_error(err: Error) -> StackBranchError {
    StackBranchError::Internal(format!("resolve stack cut: {err}"))
}

/// Positions stay valid while capture and replay fill in generations in place.
#[derive(Clone, Debug)]
pub(super) struct PlanIndex {
    pub(super) targets: Vec<PinTargets>,
    pub(super) identities: Vec<ResourceId>,
    pub(super) member_cuts: Vec<usize>,
    #[cfg(test)]
    pub(super) visits: (usize, usize),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PinTargets {
    pub(super) datasets: Vec<DatasetId>,
    pub(super) non_dataset: bool,
}

impl PlanIndex {
    pub(super) fn build(
        members: &[StackMember],
        cuts: &[StackShardCut],
    ) -> StackBranchResult<Self> {
        Self::placements(
            members.iter().map(|m| {
                Ok(ResolvedMember {
                    shard_id: m.shard_id,
                    resource_id: ResourceId::decode(m.service, &m.resource_id)?,
                })
            }),
            cuts,
        )
    }

    pub(super) fn placements(
        members: impl ExactSizeIterator<Item = StackBranchResult<ResolvedMember>>,
        cuts: &[StackShardCut],
    ) -> StackBranchResult<Self> {
        #[cfg(test)]
        super::tests::INDEX_BUILDS.set(super::tests::INDEX_BUILDS.get() + 1);
        let mut positions = HashMap::with_capacity(cuts.len());
        let mut index = Self {
            targets: vec![PinTargets::default(); cuts.len()],
            identities: Vec::with_capacity(members.len()),
            member_cuts: Vec::with_capacity(members.len()),
            #[cfg(test)]
            visits: (0, 0),
        };
        for (pos, cut) in cuts.iter().enumerate() {
            #[cfg(test)]
            {
                index.visits.0 += 1;
            }
            if positions.insert(cut.shard_id, pos).is_some() {
                return Err(StackBranchError::Internal(
                    "duplicate stack shard cut".into(),
                ));
            }
        }
        for member in members {
            let member = member?;
            index.identities.push(member.resource_id);
            #[cfg(test)]
            {
                index.visits.1 += 1;
            }
            let &pos = positions.get(&member.shard_id).ok_or_else(|| {
                StackBranchError::Internal(format!("missing cut for shard {}", member.shard_id))
            })?;
            index.member_cuts.push(pos);
            let targets = &mut index.targets[pos];
            match member.resource_id.dataset() {
                Some(dataset) => targets.datasets.push(dataset),
                None => targets.non_dataset = true,
            }
        }
        for targets in &mut index.targets {
            targets.datasets.sort_unstable();
            targets.datasets.dedup();
        }
        Ok(index)
    }
}
