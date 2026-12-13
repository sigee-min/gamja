//! Unified crash-resumable Dataset Retirement State Machine (`retire/<kind>/<dataset>`)
//! for `Bucket`, `Registry`, and `Share` containers.

use super::{
    Catalog,
    active::{RetirePhase, RetiredRecord, decode, encode},
    kv_store::{KvCondition, KvMutation, put_kv},
};
use contracts::{
    branch::BranchScope,
    containers::{RETIRE_RECORD_PREFIX, RetireKind},
    ops::quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

const RETIRE_PAYLOAD_BATCH: usize = 32;
const RETIRE_KV_BATCH: usize = 64;
/// Persisted round-robin scheduling cursor (hint only; ownership comes from routing).
/// Stored outside `retire/` so quota baseline scans of `retire/*` ignore it.
const RETIRE_CURSOR_KEY: &str = "retire_cursor";

enum PayloadPurgeStep {
    Complete,
    MoreWork,
    Deferred(pool::RetireDeferred),
}

enum RecordStep {
    Advanced(Option<DatasetId>),
    Deferred(pool::RetireDeferred),
}

fn order_retire_candidates(mut keys: Vec<String>, cursor: Option<&str>) -> Vec<String> {
    if let Some(after) = cursor
        && let Some(pos) = keys.iter().position(|k| k.as_str() > after)
    {
        keys.rotate_left(pos);
    }
    keys
}

impl Catalog {
    /// Commit `retire/*` bookkeeping through the epoch-advancing catalog write path. Retirement
    /// records never enter `active`, so this replica's cache observes its own commit.
    fn commit_retire(&self, changes: Vec<KvMutation>) -> Result<()> {
        let committed = self.records.commit(|_| Ok(changes))?;
        self.observe_commit(&committed);
        Ok(())
    }

    fn commit_retire_with_raw_deletes(
        &self,
        changes: Vec<KvMutation>,
        raw_deletes: &[&[u8]],
    ) -> Result<()> {
        let committed = self
            .records
            .commit_with_raw_deletes(|_| Ok(changes), raw_deletes)?;
        self.observe_commit(&committed);
        Ok(())
    }

    pub(in crate::catalog) fn owning_owner(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<pool::approval::Owner>> {
        if self.root_nfs_dataset == Some(dataset.0) {
            Ok(Arc::clone(&self.pool))
        } else {
            let shard = self.microstore_router.shard_for_dataset_healthy(dataset)?;
            Ok(Arc::clone(&shard.owner))
        }
    }

    /// Enqueue a `Registry` dataset into the unified crash-resumable `retire/registry/<dataset>`
    /// retirement FSM after fencing active writes.
    pub fn retire_registry_dataset(&self, dataset: DatasetId) -> Result<()> {
        let _mutation = self.mutation.lock();
        let _closed = self.gates[dataset.0 as usize % 64].close()?;
        let key = RetireKind::Registry.record_key(dataset.0);
        let record = RetiredRecord {
            kind: RetireKind::Registry,
            dataset: dataset.0,
            container_key: None,
            phase: RetirePhase::FenceHistory,
            history_fenced: false,
            owner_shard: None,
            history_shard: None,
        };
        if self.records.load(&key)?.is_some() {
            return Ok(());
        }
        if self
            .owning_owner(dataset)?
            .pool()
            .metadata()
            .is_retired(dataset)?
        {
            return Err(Error::DatasetRetiring);
        }
        self.commit_retire(vec![put_kv(key, encode(&record)?)])?;
        if let Ok(owner) = self.owning_owner(dataset) {
            owner.pool().evict_dataset_caches(dataset);
        }
        Ok(())
    }

    /// Execute one bounded crash-resumable retirement step for the next pending `retire/*` entry.
    pub fn retire_step(&self) -> Result<()> {
        let _ = self.retire_step_once()?;
        Ok(())
    }

    /// Execute one bounded retirement step; returns `true` if a pending retirement record was advanced.
    /// Fail the next Finalize batch commit for `dataset` (deterministic retirement fault tests).
    #[cfg(test)]
    pub(crate) fn fail_next_finalize_commit(&self, dataset: DatasetId) {
        tests::arm_finalize_failure(dataset);
    }

    fn list_all_retire_keys(&self) -> Result<Vec<String>> {
        let mut all = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let (page, next_after) =
                self.records
                    .list(RETIRE_RECORD_PREFIX, after.as_deref(), RETIRE_KV_BATCH)?;
            if page.is_empty() {
                break;
            }
            all.extend(page);
            match next_after {
                Some(cursor) => after = Some(cursor),
                None => break,
            }
        }
        Ok(all)
    }

    fn load_retire_cursor(&self) -> Result<Option<String>> {
        Ok(self
            .records
            .load(RETIRE_CURSOR_KEY)?
            .and_then(|raw| String::from_utf8(raw).ok()))
    }

    fn save_retire_cursor(&self, key: &str, current: Option<&str>) -> Result<()> {
        if current == Some(key) {
            return Ok(());
        }
        self.commit_retire(vec![put_kv(
            RETIRE_CURSOR_KEY.to_owned(),
            key.as_bytes().to_vec(),
        )])
    }

    /// Whether the next retirement step is `RetirePhase::Finalize` (deterministic fault tests).
    #[cfg(test)]
    pub(crate) fn next_retire_step_is_finalize(&self) -> Result<bool> {
        let keys = self.list_all_retire_keys()?;
        let cursor = self.load_retire_cursor()?;
        let ordered = order_retire_candidates(keys, cursor.as_deref());
        let Some(key) = ordered.first() else {
            return Ok(false);
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(false);
        };
        let retired: RetiredRecord = decode(&bytes)?;
        Ok(retired.phase == RetirePhase::Finalize)
    }

    #[cfg(test)]
    pub(crate) fn retirement_draining(&self, dataset: DatasetId) -> Result<bool> {
        let key = RetireKind::Registry.record_key(dataset.0);
        let bytes = self.records.load(&key)?.ok_or(Error::NotFound)?;
        Ok(decode::<RetiredRecord>(&bytes)?.phase == RetirePhase::DrainPayload)
    }

    pub fn retire_step_once(&self) -> Result<bool> {
        Ok(self.retire_step_with_finalized()?.0)
    }

    /// Execute one bounded retirement step; returns `(advanced, finalized_dataset)` where
    /// `finalized_dataset` is `Some(ds)` when `ds` completed `RetirePhase::ReleaseRoute`.
    ///
    /// A record blocked by an independent payload root (WORM or projection hold) is left fenced
    /// and unchanged while selection advances to the next eligible record via the persisted
    /// round-robin cursor.
    pub fn retire_step_with_finalized(&self) -> Result<(bool, Option<DatasetId>)> {
        let _mutation = self.mutation.lock();
        let keys = self.list_all_retire_keys()?;
        if keys.is_empty() {
            if self.records.load(RETIRE_CURSOR_KEY)?.is_some() {
                self.commit_retire(vec![KvMutation {
                    key: RETIRE_CURSOR_KEY.to_owned(),
                    condition: KvCondition::Any,
                    value: None,
                }])?;
            }
            return Ok((false, None));
        }
        let cursor = self.load_retire_cursor()?;
        let ordered = order_retire_candidates(keys, cursor.as_deref());
        let is_only_record = ordered.len() == 1;
        let mut last_deferred: Option<String> = None;

        for key in ordered {
            match self.step_retire_record(&key, cursor.as_deref(), is_only_record)? {
                RecordStep::Advanced(finalized) => return Ok((true, finalized)),
                RecordStep::Deferred(_reason) => {
                    last_deferred = Some(key);
                }
            }
        }
        if let Some(last) = last_deferred {
            self.save_retire_cursor(&last, cursor.as_deref())?;
        }
        Ok((false, None))
    }

    fn step_retire_record(
        &self,
        key: &str,
        cursor: Option<&str>,
        is_only_record: bool,
    ) -> Result<RecordStep> {
        let Some(bytes) = self.records.load(key)? else {
            return Ok(RecordStep::Advanced(None));
        };
        let mut retired: RetiredRecord = decode(&bytes)?;
        let ds = DatasetId(retired.dataset);
        if retired.kind.record_key(ds.0) != key {
            return Err(Error::corruption(
                "dataset retirement record identity mismatch",
            ));
        }
        if !retired.history_fenced
            && !matches!(
                retired.phase,
                RetirePhase::FenceHistory | RetirePhase::DropHistoryPins
            )
        {
            // Older pending records did not establish the dataset history fence.
            retired.phase = RetirePhase::FenceHistory;
        }
        let owner = self.owning_owner(ds)?;
        owner.runtime().require_writable()?;
        let pool = owner.pool();
        let shards = self.microstore_router.shards();
        if let Some(id) = retired.owner_shard
            && !shards.iter().any(|s| s.shard_id == id)
        {
            return Err(Error::Conflict("retiring shard is not mounted".into()));
        }
        // Re-run the checkpoint barrier on every owner, including after promotion.
        if !matches!(
            retired.phase,
            RetirePhase::FenceHistory | RetirePhase::DropHistoryPins
        ) {
            let fence = contracts::branch_cow::pins::retire_fence_key(ds, retired.kind);
            for shard in &*shards {
                shard.check_healthy()?;
                // A restart can mount a new shard after the old set was fenced.
                // Repeat the history barrier before accepting any purge there.
                if retired.phase != RetirePhase::ReleaseRoute
                    && shard.snapshot()?.get(&fence)?.is_none()
                {
                    retired.phase = RetirePhase::DropHistoryPins;
                    retired.history_fenced = false;
                    self.commit_retire(vec![put_kv(key.to_owned(), encode(&retired)?)])?;
                    return Ok(RecordStep::Advanced(None));
                }
                if !shard.runtime().checkpoint_for_retirement(ds)? {
                    self.save_retire_cursor(key, cursor)?;
                    return Ok(RecordStep::Advanced(None));
                }
            }
        }
        let cursor_kv = || put_kv(RETIRE_CURSOR_KEY.to_owned(), key.as_bytes().to_vec());

        match retired.phase {
            RetirePhase::FenceHistory => {
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                if self.root_nfs_dataset != Some(ds.0) {
                    retired.owner_shard = Some(
                        self.microstore_router
                            .shard_for_dataset_healthy(ds)?
                            .shard_id,
                    );
                }
                retired.phase = RetirePhase::DropHistoryPins;
                self.commit_retire(vec![put_kv(key.to_owned(), encode(&retired)?), cursor_kv()])?;
            }
            RetirePhase::DropHistoryPins => {
                let legacy_scope = retired.container_key.as_deref().and_then(|container| {
                    let (_, name) = container.split_once('/')?;
                    match retired.kind {
                        RetireKind::Bucket => Some(BranchScope::Bucket(name.to_owned())),
                        RetireKind::Share => Some(BranchScope::Namespace(name.to_owned())),
                        RetireKind::Registry => None,
                    }
                });
                // Reinstall all fences before any shard drops pins, including after a restart.
                let shards = self.microstore_router.shards();
                for shard in &*shards {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                for shard in &*shards {
                    shard.branch_store().drop_dataset_history(
                        ds,
                        retired.kind,
                        legacy_scope.as_ref(),
                    )?;
                }
                retired.history_fenced = true;
                retired.history_shard = None;
                retired.phase = RetirePhase::DrainPayload;
                self.commit_retire(vec![put_kv(key.to_owned(), encode(&retired)?), cursor_kv()])?;
            }
            RetirePhase::DrainPayload => {
                for shard in self
                    .microstore_router
                    .shards_from_id(retired.history_shard)?
                {
                    let more = shard
                        .branch_store()
                        .purge_dataset_history_batch(ds, retired.kind)?;
                    let previous = retired.history_shard.replace(shard.shard_id);
                    if more {
                        if previous == retired.history_shard {
                            self.save_retire_cursor(key, cursor)?;
                        } else {
                            self.commit_retire(vec![
                                put_kv(key.to_owned(), encode(&retired)?),
                                cursor_kv(),
                            ])?;
                        }
                        return Ok(RecordStep::Advanced(None));
                    }
                }
                let outbox_purged = owner.runtime().purge_dataset_outbox_batch(ds)?;
                if outbox_purged > 0 {
                    self.commit_retire(vec![
                        put_kv(key.to_owned(), encode(&retired)?),
                        cursor_kv(),
                    ])?;
                    return Ok(RecordStep::Advanced(None));
                }
                if retired.kind == RetireKind::Share && pool.contains_filesystem(ds)? {
                    let fs = if self.root_nfs_dataset == Some(ds.0) {
                        self.pool.filesystem(ds, false)?
                    } else {
                        self.microstore_router
                            .shard_for_dataset_healthy(ds)?
                            .filesystem(ds, false)?
                    };
                    fs.reconcile()?;
                    // The fenced dataset is no longer a live namespace. Its bounded
                    // payload drain can leave dangling directory entries across a crash;
                    // never run the live tree/orphan reaper over that partial namespace.
                    let drained = fs.drain_for_retirement_batch(RETIRE_PAYLOAD_BATCH)?;
                    if drained > 0 {
                        self.commit_retire(vec![
                            put_kv(key.to_owned(), encode(&retired)?),
                            cursor_kv(),
                        ])?;
                        return Ok(RecordStep::Advanced(None));
                    }
                }
                retired.phase = RetirePhase::PurgeMetadata;
                self.commit_retire(vec![put_kv(key.to_owned(), encode(&retired)?), cursor_kv()])?;
            }
            RetirePhase::PurgeMetadata | RetirePhase::PurgeFilesystem => {
                let files = retired.phase == RetirePhase::PurgeFilesystem;
                if files {
                    self.remove_file_entry(ds.0);
                }
                // Commit an empty batch too. A shard that never checkpointed
                // a local namespace can still have an old approval on replay.
                for shard in &*shards {
                    let deleted = if files {
                        shard.runtime().purge_filesystem_dataset_batch(ds)?
                    } else {
                        shard.runtime().purge_dataset_metadata_batch(ds)?
                    };
                    if deleted != 0 {
                        self.save_retire_cursor(key, cursor)?;
                        return Ok(RecordStep::Advanced(None));
                    }
                }
                retired.phase = if files {
                    RetirePhase::PurgeBlobs
                } else {
                    RetirePhase::PurgeFilesystem
                };
                self.commit_retire(vec![put_kv(key.to_owned(), encode(&retired)?), cursor_kv()])?;
            }
            RetirePhase::PurgeBlobs => match self.purge_retired_payload_step(ds)? {
                PayloadPurgeStep::Complete => {
                    retired.phase = RetirePhase::Finalize;
                    self.commit_retire(vec![
                        put_kv(key.to_owned(), encode(&retired)?),
                        cursor_kv(),
                    ])?;
                }
                PayloadPurgeStep::MoreWork => {
                    self.save_retire_cursor(key, cursor)?;
                }
                PayloadPurgeStep::Deferred(reason) => return Ok(RecordStep::Deferred(reason)),
            },
            RetirePhase::Finalize => {
                self.remove_file_entry(ds.0);
                pool.evict_dataset_caches(ds);
                let residuals = pool.dataset_residual_counts(ds)?;
                let mut drained = true;
                for shard in &*shards {
                    let counts = shard.pool().dataset_residual_counts(ds)?;
                    drained &=
                        counts.storage_is_zero() && shard.pool().metadata().is_retired(ds)?;
                }
                if !drained || !residuals.storage_is_zero() {
                    retired.phase = RetirePhase::DrainPayload;
                    self.commit_retire(vec![
                        put_kv(key.to_owned(), encode(&retired)?),
                        cursor_kv(),
                    ])?;
                    return Ok(RecordStep::Advanced(None));
                }
                // A replica may have checkpointed a counter the promoted
                // owner never saw. Replicate deletes even for local misses.
                for shard in &*shards {
                    if !Arc::ptr_eq(&shard.owner, &owner) {
                        shard.runtime().delete_dataset_quota_counter(ds)?;
                    }
                }
                // The route pin stays until the counter is gone, so a failed or interrupted
                // batch below retries against the same owner regardless of current placement.
                let quota_key = quota_dataset_bytes_key(ds);
                let colocated_on_catalog_shard = Arc::ptr_eq(&owner, &self.pool);
                if !colocated_on_catalog_shard {
                    owner.runtime().delete_dataset_quota_counter(ds)?;
                    if !pool.dataset_residual_counts(ds)?.is_zero() {
                        retired.phase = RetirePhase::DrainPayload;
                        self.commit_retire(vec![
                            put_kv(key.to_owned(), encode(&retired)?),
                            cursor_kv(),
                        ])?;
                        return Ok(RecordStep::Advanced(None));
                    }
                }
                let container_key = retired.container_key.take();
                retired.phase = RetirePhase::ReleaseRoute;
                let mut changes = vec![put_kv(key.to_owned(), encode(&retired)?), cursor_kv()];
                if let Some(container_k) = container_key {
                    changes.push(KvMutation {
                        key: container_k,
                        condition: KvCondition::Any,
                        value: None,
                    });
                }
                #[cfg(test)]
                tests::take_finalize_failure(ds)?;
                if colocated_on_catalog_shard {
                    self.commit_retire_with_raw_deletes(changes, &[&quota_key])?;
                } else {
                    self.commit_retire(changes)?;
                }
            }
            RetirePhase::ReleaseRoute => {
                // A promoted replica can still need to finish its local purge.
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                match self.purge_retired_payload_step(ds)? {
                    PayloadPurgeStep::Complete => {}
                    PayloadPurgeStep::MoreWork => {
                        self.save_retire_cursor(key, cursor)?;
                        return Ok(RecordStep::Advanced(None));
                    }
                    PayloadPurgeStep::Deferred(reason) => return Ok(RecordStep::Deferred(reason)),
                }
                for shard in &*shards {
                    let counts = shard.pool().dataset_residual_counts(ds)?;
                    if !counts.is_zero() {
                        return Err(Error::Conflict(
                            "dataset retirement still has shard residuals".into(),
                        ));
                    }
                }
                self.microstore_router.unpin_dataset(ds)?;
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .clear_dataset_history_fence(ds, retired.kind)?;
                }
                let mut changes = vec![KvMutation {
                    key: key.to_owned(),
                    condition: KvCondition::Any,
                    value: None,
                }];
                if is_only_record {
                    changes.push(KvMutation {
                        key: RETIRE_CURSOR_KEY.to_owned(),
                        condition: KvCondition::Any,
                        value: None,
                    });
                } else {
                    changes.push(cursor_kv());
                }
                self.commit_retire(changes)?;
                return Ok(RecordStep::Advanced(Some(ds)));
            }
        }
        Ok(RecordStep::Advanced(None))
    }

    fn purge_retired_payload_step(&self, dataset: DatasetId) -> Result<PayloadPurgeStep> {
        let fence = pool::WormRetentionFence::enter();
        // Shard publication takes the exclusive side. Capture the topology
        // under the fence so a newly mounted root cannot escape inspection.
        let mounted = self.microstore_router.shards();
        let shards = &*mounted;
        for shard in shards {
            shard.runtime().require_writable()?;
            let pool = shard.pool();
            if !pool.metadata().is_retired(dataset)?
                || pool.metadata().dataset_key_count(dataset)? != 0
            {
                shard.runtime().purge_dataset_metadata_batch(dataset)?;
                return Ok(PayloadPurgeStep::MoreWork);
            }
            // A new shard mounted during ReleaseRoute also needs the
            // filesystem command to finish metadata replay on its peers.
            if shard.runtime().purge_filesystem_dataset_batch(dataset)? != 0 {
                return Ok(PayloadPurgeStep::MoreWork);
            }
            if let Some(reason) = pool.dataset_payload_hold(dataset)? {
                return Ok(PayloadPurgeStep::Deferred(reason));
            }
        }
        for shard in shards {
            match shard.runtime().purge_dataset_blobs_batch(dataset, &fence)? {
                pool::BlobPurgeBatch::Purged(0) => {}
                pool::BlobPurgeBatch::Purged(_) => return Ok(PayloadPurgeStep::MoreWork),
                pool::BlobPurgeBatch::Deferred(reason) => {
                    return Ok(PayloadPurgeStep::Deferred(reason));
                }
            }
        }
        Ok(PayloadPurgeStep::Complete)
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions.
    pub fn retire_all_until_done(&self, max_steps: usize) -> Result<usize> {
        Ok(self.retire_all_with_finalized(max_steps)?.0)
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions, returning
    /// `(steps, finalized_datasets)`.
    pub fn retire_all_with_finalized(&self, max_steps: usize) -> Result<(usize, Vec<DatasetId>)> {
        let mut steps = 0usize;
        let mut finalized = Vec::new();
        while steps < max_steps {
            let (advanced, maybe_ds) = self.retire_step_with_finalized()?;
            if !advanced {
                break;
            }
            if let Some(ds) = maybe_ds {
                finalized.push(ds);
            }
            steps += 1;
        }
        if steps == max_steps
            && !self
                .records
                .list(RETIRE_RECORD_PREFIX, None, 1)?
                .0
                .is_empty()
        {
            return Err(Error::ResourceExhausted(
                "dataset retirement exceeded step budget".into(),
            ));
        }
        Ok((steps, finalized))
    }
}

#[cfg(test)]
mod tests;
