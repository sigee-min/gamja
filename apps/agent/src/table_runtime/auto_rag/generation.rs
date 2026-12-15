//! Auto-index generation history and the durable fence around retirement.

use super::{catalog_port::GenerationActivation, runtime::AutoRagRuntime};
use contracts::{
    auto_rag::{
        BucketAutoIndexJobRecord, GenerationRetirement, RetiringGeneration,
        auto_index_generation_retired,
    },
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    table::TableId,
};
use model::{Error, Result, log};
use table::auto_rag::AutoRagWorker;

/// The read-only branch operations needed by generation retirement.
pub trait AutoRagBranchReader: Send + Sync {
    fn list_branches(&self) -> Result<Vec<BranchRef>>;
    fn pinned_table(&self, branch: &BranchId, table: &str) -> Result<TableId>;
}

#[derive(Debug)]
enum RetirementDeferred {
    BranchHoldsGeneration(BranchId),
    BranchBindingsUnavailable(Error),
}

impl AutoRagRuntime {
    pub(super) fn drain_retired_generations(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        now: u64,
    ) -> Result<usize> {
        let worker = self.zero_egress_worker();
        let catalog = self.catalog_port();
        let mut dropped = 0;
        for i in 0..job.retiring_generations.len() {
            let generation = job.retiring_generations[i].clone();
            if !generation.owned
                || generation.state == GenerationRetirement::Dropped
                || now < generation.drain_until_ms
            {
                continue;
            }
            checkpoint_retirement(&worker, job, i, GenerationRetirement::Retiring)?;

            // On retry, a missing table means the drop already committed. Keep the fence
            // while finishing manifest cleanup, even if a historical fork now exists.
            match catalog.get_table_by_id(generation.table_id) {
                Ok(_) => {
                    if generation.activated_at.is_some()
                        && let Err(reason) = self.check_branch_bindings(job, generation.table_id)
                    {
                        checkpoint_retirement(&worker, job, i, GenerationRetirement::Pending)?;
                        log::debug(
                            "auto_rag",
                            "generation retirement deferred",
                            &[
                                log::Field::str("bucket", &job.bucket),
                                log::Field::u64("generation", generation.generation),
                                match &reason {
                                    RetirementDeferred::BranchHoldsGeneration(branch) => {
                                        log::Field::display("holding_branch", branch)
                                    }
                                    RetirementDeferred::BranchBindingsUnavailable(error) => {
                                        log::Field::display("branch_read_error", error)
                                    }
                                },
                            ],
                        );
                        continue;
                    }
                    if self.enrolled {
                        catalog.drop_generation(&job.policy_id, generation.generation)?;
                    }
                    match catalog.delete_hidden_generation_table(generation.table_id) {
                        Ok(()) | Err(Error::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
                Err(Error::NotFound) => {
                    if self.enrolled {
                        catalog.drop_generation(&job.policy_id, generation.generation)?;
                    }
                }
                Err(err) => return Err(err),
            }
            worker.delete_generation_manifests(&job.policy_id, generation.generation)?;
            checkpoint_retirement(&worker, job, i, GenerationRetirement::Dropped)?;
            dropped += 1;
        }
        Ok(dropped)
    }

    fn check_branch_bindings(
        &self,
        job: &BucketAutoIndexJobRecord,
        table_id: TableId,
    ) -> std::result::Result<(), RetirementDeferred> {
        let unavailable = RetirementDeferred::BranchBindingsUnavailable;
        let reader = self
            .branch_reader
            .load_full()
            .and_then(|reader| reader.upgrade())
            .ok_or_else(|| {
                unavailable(Error::backend_message(
                    "auto-index branch reader unavailable",
                ))
            })?;
        for branch in reader.list_branches().map_err(unavailable)? {
            if branch.status != BranchStatus::Deleted
                && generation_scope_matches(job, &branch.scope)
                && has_generation_at(job, branch.base_timestamp_ms)
                && reader
                    .pinned_table(&branch.branch_id, &job.target_table)
                    .map_err(unavailable)?
                    == table_id
            {
                return Err(RetirementDeferred::BranchHoldsGeneration(branch.branch_id));
            }
        }
        Ok(())
    }

    /// Serialize fork creation with retirement's branch census and generation cut-over.
    pub(crate) fn with_generation_fork<T>(
        &self,
        scope: &str,
        as_of: Option<u64>,
        create: impl FnOnce(Option<TableId>) -> Result<T>,
    ) -> Result<T> {
        let _process_guard = self.process_lock.lock();
        let table_id = scope.parse::<u64>().ok().map(TableId);
        let binding = self.branch_generation(
            Some(scope),
            table_id,
            as_of.unwrap_or_else(|| self.generation_activation_time()),
            None,
        )?;
        create(binding.map(|generation| generation.id))
    }

    fn resolve_branch_generation(
        &self,
        table_name: Option<&str>,
        table_id: Option<TableId>,
        fork_as_of: u64,
        named: Option<(&BranchRef, &dyn AutoRagBranchReader)>,
    ) -> Result<Option<BranchGeneration>> {
        for job in self.zero_egress_worker().list_bucket_jobs()? {
            if !job.owned
                || named.is_some_and(|(branch, _)| !generation_scope_matches(&job, &branch.scope))
                || !(table_name == Some(job.target_table.as_str())
                    || table_id.is_some_and(|id| generation_id_matches(&job, id)))
            {
                continue;
            }
            // A clock tick can contain both a fork and a swap. Only the pinned
            // catalog snapshot distinguishes named forks on opposite sides.
            if let Some((branch, reader)) = named {
                if !has_generation_at(&job, fork_as_of) {
                    return Ok(None);
                }
                let id = reader.pinned_table(&branch.branch_id, &job.target_table)?;
                if let Some(ret) = job
                    .retiring_generations
                    .iter()
                    .find(|ret| ret.table_id == id && ret.activated_at.is_some())
                {
                    return Ok(Some(BranchGeneration::historical(&job, ret)));
                }
                let generation = if id == job.active_table_id {
                    job.active_generation
                } else if let Some(pending) = job
                    .pending_generation
                    .as_ref()
                    .filter(|pending| pending.table_id == id)
                {
                    pending.generation
                } else {
                    return Err(Error::conflict("unknown pinned auto-index generation"));
                };
                return Ok(Some(BranchGeneration {
                    id,
                    generation,
                    table: job.target_table,
                    historical: false,
                    state: GenerationRetirement::Pending,
                }));
            }
            if fork_as_of < job.activated_at {
                return Ok(historical_generation(&job, fork_as_of)
                    .map(|ret| BranchGeneration::historical(&job, ret)));
            }
            let mut generation = job.active_generation;
            let mut id = job.active_table_id;
            let mut historical = false;
            if let Some(pending) = &job.pending_generation {
                match self
                    .catalog_port()
                    .read_generation_activation(pending.table_id)
                {
                    GenerationActivation::NotActivated => {}
                    GenerationActivation::Activated(at) if fork_as_of >= at => {
                        generation = pending.generation;
                        id = pending.table_id;
                    }
                    GenerationActivation::Activated(_) => historical = true,
                    GenerationActivation::Unavailable(error) => {
                        return Err(Error::ResourceExhausted(
                            format!(
                                "auto-index generation {} activation unavailable: {error}",
                                pending.table_id.get()
                            )
                            .into(),
                        ));
                    }
                }
            }
            return Ok(Some(BranchGeneration {
                id,
                generation,
                table: job.target_table,
                historical,
                state: GenerationRetirement::Pending,
            }));
        }
        Ok(None)
    }

    /// Resolve the generation for the branch's fork timestamp from live Auto-RAG metadata,
    /// failing closed when the selected generation has entered retirement or been dropped.
    pub(crate) fn branch_generation(
        &self,
        table_name: Option<&str>,
        table_id: Option<TableId>,
        fork_as_of: u64,
        named: Option<(&BranchRef, &dyn AutoRagBranchReader)>,
    ) -> Result<Option<BranchGeneration>> {
        let Some(binding) =
            self.resolve_branch_generation(table_name, table_id, fork_as_of, named)?
        else {
            return Ok(None);
        };
        if binding.state != GenerationRetirement::Pending {
            return Err(binding.retired());
        }
        Ok(Some(binding))
    }
}

pub(crate) struct BranchGeneration {
    pub id: TableId,
    generation: u64,
    table: String,
    historical: bool,
    state: GenerationRetirement,
}

impl BranchGeneration {
    fn historical(job: &BucketAutoIndexJobRecord, ret: &RetiringGeneration) -> Self {
        Self {
            id: ret.table_id,
            generation: ret.generation,
            historical: true,
            state: ret.state,
            table: job.target_table.clone(),
        }
    }

    fn retired(&self) -> Error {
        auto_index_generation_retired(&self.table, self.generation)
    }

    pub(crate) fn map_schema_error(&self, error: Error) -> Error {
        if self.historical && matches!(error, Error::NotFound) {
            self.retired()
        } else {
            error
        }
    }
}

fn generation_id_matches(job: &BucketAutoIndexJobRecord, id: TableId) -> bool {
    id == job.active_table_id
        || job
            .pending_generation
            .as_ref()
            .is_some_and(|pending| id == pending.table_id)
        || job
            .retiring_generations
            .iter()
            .any(|ret| id == ret.table_id)
}

fn generation_scope_matches(job: &BucketAutoIndexJobRecord, scope: &BranchScope) -> bool {
    let BranchScope::Table(target) = scope else {
        return false;
    };
    *target == job.target_table
        || target
            .parse::<u64>()
            .ok()
            .is_some_and(|id| generation_id_matches(job, TableId(id)))
}

fn has_generation_at(job: &BucketAutoIndexJobRecord, timestamp: u64) -> bool {
    timestamp >= job.activated_at || historical_generation(job, timestamp).is_some()
}

fn historical_generation(
    job: &BucketAutoIndexJobRecord,
    fork_as_of: u64,
) -> Option<&RetiringGeneration> {
    if fork_as_of >= job.activated_at {
        return None;
    }
    job.retiring_generations
        .iter()
        .filter(|ret| ret.activated_at.is_some_and(|at| at <= fork_as_of))
        .max_by_key(|ret| (ret.activated_at, ret.generation))
}

fn checkpoint_retirement(
    worker: &AutoRagWorker,
    job: &mut BucketAutoIndexJobRecord,
    index: usize,
    state: GenerationRetirement,
) -> Result<()> {
    if job.retiring_generations[index].state != state {
        let mut next = job.clone();
        next.retiring_generations[index].state = state;
        worker.compare_and_put_bucket_job(job, &next)?;
        *job = next;
    }
    Ok(())
}
