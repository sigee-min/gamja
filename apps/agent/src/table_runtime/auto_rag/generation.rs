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
use parking_lot::{Mutex, RwLock};
use std::sync::{Arc, LazyLock, Weak};
use table::auto_rag::AutoRagWorker;

const MAX_GENERATION_INSPECTIONS_PER_TURN: usize = 4;
const MAX_VOLATILE_RETIRE_CURSORS: usize = 64;

pub(super) struct RetirementStep {
    pub(super) work: usize,
    pub(super) yielded: bool,
}

struct VolatileRetireEntry {
    owner: Weak<RwLock<u64>>,
    bucket: String,
    next_generation_after: Option<u64>,
    cleanups: Vec<(u64, Vec<u8>)>,
}

static VOLATILE_RETIRE_CURSORS: LazyLock<Mutex<Vec<VolatileRetireEntry>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

fn with_retire_cursor<R>(
    owner: &Arc<RwLock<u64>>,
    bucket: &str,
    f: impl FnOnce(&mut VolatileRetireEntry) -> R,
) -> R {
    let weak = Arc::downgrade(owner);
    let mut table = VOLATILE_RETIRE_CURSORS.lock();
    table.retain(|e| e.owner.strong_count() > 0);
    let pos = table
        .iter()
        .position(|e| Weak::ptr_eq(&e.owner, &weak) && e.bucket == bucket);
    let idx = match pos {
        Some(idx) => idx,
        None => {
            if table.len() >= MAX_VOLATILE_RETIRE_CURSORS {
                table.remove(0);
            }
            table.push(VolatileRetireEntry {
                owner: weak,
                bucket: bucket.to_owned(),
                next_generation_after: None,
                cleanups: Vec::new(),
            });
            table.len() - 1
        }
    };
    f(&mut table[idx])
}

fn clear_retire_cursor(owner: &Arc<RwLock<u64>>, bucket: &str) {
    let weak = Arc::downgrade(owner);
    let mut table = VOLATILE_RETIRE_CURSORS.lock();
    table.retain(|e| {
        e.owner.strong_count() > 0 && !(Weak::ptr_eq(&e.owner, &weak) && e.bucket == bucket)
    });
}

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
        Ok(self.advance_retired_generations(job, now, false)?.work)
    }

    pub(super) fn step_retired_generations(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        now: u64,
    ) -> Result<RetirementStep> {
        self.advance_retired_generations(job, now, true)
    }

    fn advance_retired_generations(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        now: u64,
        bounded: bool,
    ) -> Result<RetirementStep> {
        let len = job.retiring_generations.len();
        if len == 0 {
            clear_retire_cursor(&self.policy_gate, &job.bucket);
            return Ok(RetirementStep {
                work: 0,
                yielded: false,
            });
        }
        let start = if bounded {
            with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                entry.next_generation_after.map_or(0, |after| {
                    job.retiring_generations
                        .iter()
                        .position(|r| r.generation == after)
                        .map_or(0, |idx| (idx + 1) % len)
                })
            })
        } else {
            0
        };
        let worker = self.zero_egress_worker();
        let catalog = self.catalog_port();
        let mut work = 0usize;
        let mut inspected = 0usize;
        let mut has_eligible = false;
        for offset in 0..len {
            if bounded && inspected >= MAX_GENERATION_INSPECTIONS_PER_TURN {
                break;
            }
            let i = (start + offset) % len;
            let generation = job.retiring_generations[i].clone();
            if !generation.owned
                || generation.state == GenerationRetirement::Dropped
                || now < generation.drain_until_ms
            {
                continue;
            }
            has_eligible = true;
            inspected += 1;
            checkpoint_retirement(&worker, job, i, GenerationRetirement::Retiring)?;

            let drop_result: Result<bool> = (|| {
                // On retry, a missing table means the drop already committed. Keep the fence
                // while finishing manifest cleanup, even if a historical fork now exists.
                match catalog.get_table_by_id(generation.table_id) {
                    Ok(_) => {
                        if generation.activated_at.is_some()
                            && let Err(reason) =
                                self.check_branch_bindings(job, generation.table_id)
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
                            return Ok(false);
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
                Ok(true)
            })();

            match drop_result {
                Ok(false) => {
                    if bounded {
                        with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                            entry.cleanups.retain(|(g, _)| *g != generation.generation);
                            entry.next_generation_after = Some(generation.generation);
                        });
                    }
                    continue;
                }
                Ok(true) => {}
                Err(err) => {
                    if bounded {
                        with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                            entry.cleanups.retain(|(g, _)| *g != generation.generation);
                            entry.next_generation_after = Some(generation.generation);
                        });
                    }
                    return Err(err);
                }
            }

            if !bounded {
                worker.delete_generation_manifests(
                    job,
                    generation.generation,
                    generation.table_id,
                )?;
                checkpoint_retirement(&worker, job, i, GenerationRetirement::Dropped)?;
                clear_retire_cursor(&self.policy_gate, &job.bucket);
                work = work.saturating_add(1);
                continue;
            }

            let mut cursor = with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                entry
                    .cleanups
                    .iter()
                    .position(|(g, _)| *g == generation.generation)
                    .map(|idx| entry.cleanups.remove(idx).1)
            });
            let step_res = worker.step_generation_manifest_cleanup(
                job,
                generation.generation,
                generation.table_id,
                &mut cursor,
            );
            match step_res {
                Ok((complete, deleted)) => {
                    with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                        entry.next_generation_after = Some(generation.generation);
                        if !complete && let Some(next_cursor) = cursor {
                            if entry.cleanups.len() >= MAX_GENERATION_INSPECTIONS_PER_TURN {
                                entry.cleanups.remove(0);
                            }
                            entry.cleanups.push((generation.generation, next_cursor));
                        }
                    });
                    if complete {
                        checkpoint_retirement(&worker, job, i, GenerationRetirement::Dropped)?;
                    }
                    return Ok(RetirementStep {
                        work: work.saturating_add(deleted.max(1)),
                        yielded: true,
                    });
                }
                Err(err) => {
                    with_retire_cursor(&self.policy_gate, &job.bucket, |entry| {
                        entry.next_generation_after = Some(generation.generation);
                    });
                    return Err(err);
                }
            }
        }
        if !has_eligible {
            clear_retire_cursor(&self.policy_gate, &job.bucket);
        }
        Ok(RetirementStep {
            work,
            yielded: false,
        })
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
