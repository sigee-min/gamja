#![forbid(unsafe_code)]
//! Per-bucket Auto-Index toggle (`PutBucketAutoIndex`, `GetBucketAutoIndex`, `DeleteBucketAutoIndex`),
//! policy conflict enforcement, and generation `n -> n+1` lifecycle initiation.

use super::{
    bucket_policy::build_toggle_policy, catalog_port::AutoRagCatalog, runtime::AutoRagRuntime,
};
use contracts::{
    auto_rag::{
        AutoRagPolicy, BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord,
        BucketAutoIndexPhase, BucketAutoIndexStatus, DEFAULT_MAX_BYTES, GenerationRetirement,
        MAX_BUCKET_GENERATION_HISTORY, PendingGeneration, PutBucketAutoIndexReq,
        RetiringGeneration, auto_index_id_conflict, auto_index_table_conflict,
        bucket_auto_index_policy_id, default_bucket_auto_index_table,
    },
    table::{TableGeneration, TableId, TableName, TableSpec, allocate_table_incarnation},
    validation::validate_bucket_name,
};
use model::{Error, Result, time::now_ms};
use std::sync::atomic::Ordering;
use table::auto_rag::default_rag_table_schema;

impl AutoRagRuntime {
    fn require_disabled_reservation(&self, policy: &AutoRagPolicy) -> Result<()> {
        if policy.enabled
            || !self
                .zero_egress_worker()
                .has_disabled_bucket_reservation(&policy.policy_id)?
        {
            return Err(unowned_table(&policy.target_table));
        }
        Ok(())
    }

    fn remove_bucket_policy(
        &self,
        id: &str,
        mut observed: Option<AutoRagPolicy>,
        epoch: &mut u64,
    ) -> Result<()> {
        let worker = self.zero_egress_worker();
        // Disable ingest before bounded cleanup, then delete only that revision.
        if let Some(policy) = observed.as_ref().filter(|p| p.enabled) {
            let mut disabled = policy.clone();
            disabled.enabled = false;
            disabled.updated_at_ms = now_ms();
            let binding = policy
                .binding
                .as_ref()
                .ok_or_else(|| Error::corruption("missing Auto-RAG policy binding"))?;
            disabled.binding = Some(binding.next_revision()?);
            worker.replace_policy(&disabled, Some(policy))?;
            observed = Some(disabled);
            *epoch = epoch.saturating_add(1);
            self.policy_epoch.store(*epoch, Ordering::Release);
        }
        worker.delete_observed(id, observed.as_ref())?;
        *epoch = epoch.saturating_add(1);
        self.policy_epoch.store(*epoch, Ordering::Release);
        Ok(())
    }

    pub(crate) fn fresh_job(
        policy: &contracts::auto_rag::AutoRagPolicy,
        table_id: TableId,
        activated_at: u64,
        now: u64,
    ) -> BucketAutoIndexJobRecord {
        BucketAutoIndexJobRecord {
            bucket: policy.source_bucket.clone(),
            policy_id: policy.policy_id.clone(),
            target_table: policy.target_table.clone(),
            active_generation: 0,
            active_table_id: table_id,
            owned: true,
            activated_at,
            active_provider_fingerprint: policy.provider_fingerprint(),
            backfill_cursor_after_key: None,
            backfill_done: false,
            backfill_indexed: 0,
            backfill_pending: 0,
            backfill_failed: 0,
            pending_generation: None,
            retiring_generations: Vec::new(),
            last_reconciled_ms: None,
            updated_at_ms: now,
        }
    }

    pub(crate) fn plan_index(
        &self,
        c: &contracts::stack_rpc::mutation::MutationContext,
        request: Option<&PutBucketAutoIndexReq>,
        owner: &[u8; 32],
        replay: bool,
    ) -> Result<(
        Option<contracts::auto_rag::AutoRagPolicy>,
        Option<contracts::auto_rag::AutoRagPolicy>,
    )> {
        use contracts::stack_rpc::mutation::Action;
        let id = bucket_auto_index_policy_id(&c.name)?;
        let observed = self.get_policy(&id)?;
        if let Some(old) = &observed {
            self.check_binding(old)?;
        }
        match (&c.action, &observed) {
            (Action::Create, None) => {}
            (Action::Update(_) | Action::DisableRetain(_) | Action::Delete(_), Some(old)) => {
                let binding = old.binding.as_ref().ok_or(Error::Unauthorized)?;
                if old.source_bucket != c.name
                    || (replay && old.enabled)
                    || c.expected_revision
                        .and_then(|rev| rev.checked_add(u64::from(replay)))
                        != Some(binding.revision)
                    || c.dependencies.get("incarnation") != Some(&binding.incarnation.to_string())
                {
                    return Err(Error::conflict("Auto-Index configuration changed"));
                }
                if !self.zero_egress_worker().owns_index(&id, owner)? {
                    return Err(Error::Unauthorized);
                }
            }
            _ => return Err(Error::conflict("Auto-Index configuration changed")),
        }
        let target = observed
            .as_ref()
            .map(|p| p.target_table.clone())
            .or_else(|| request.and_then(|r| r.target_table.clone()))
            .unwrap_or(default_bucket_auto_index_table(&c.name)?);
        self.check_unshared_bucket_table(&id, &target)?;
        if replay {
            return Ok((observed.clone(), observed));
        }
        if c.retains_index() {
            let mut disabled = observed.clone().ok_or(Error::Unauthorized)?;
            disabled.enabled = false;
            disabled.updated_at_ms = now_ms();
            disabled.binding = Some(
                disabled
                    .binding
                    .as_ref()
                    .ok_or(Error::Unauthorized)?
                    .next_revision()?,
            );
            return Ok((observed, Some(disabled)));
        }
        let mut next = request
            .map(|req| {
                if req.target_table.as_ref().is_some_and(|n| n != &target) {
                    return Err(Error::FeatureNotActive);
                }
                build_toggle_policy(&id, &target, req, observed.as_ref(), now_ms())
            })
            .transpose()?;
        if let Some(policy) = &mut next
            && self.zero_egress_worker().has_source()
        {
            policy.source_owner = Some(self.live_owner(&c.name)?);
        }
        if let Some(p) = &mut next {
            self.bind_provider(p, false)?;
        }
        if let Some(p) = &observed
            && let Some(id) = &p.provider_id
            && self
                .provider(self.provider_account(p)?, id)?
                .credentials()
                .is_some()
        {
            return Err(Error::FeatureNotActive);
        }
        Ok((observed, next))
    }

    pub(crate) fn with_index_owner<T>(
        &self,
        publish: bool,
        run: impl FnOnce(&table::auto_rag::AutoRagWorker) -> Result<T>,
    ) -> Result<T> {
        let _process = self.process_lock.lock();
        let mut epoch = self.policy_gate.write();
        let result = run(&self.zero_egress_worker());
        if publish {
            *epoch = epoch.saturating_add(1);
            self.policy_epoch.store(*epoch, Ordering::Release);
        }
        result
    }

    /// Enable, update, or disable bucket auto-index (`bucket.<bucket>`).
    ///
    /// - Fails closed with `AutoIndexIdConflict` (writing nothing) if `bucket.<b>` exists with
    ///   a different `source_bucket`.
    pub fn put_bucket_auto_index(
        &self,
        req: &PutBucketAutoIndexReq,
    ) -> Result<BucketAutoIndexStatus> {
        req.validate()?;
        let policy_id = bucket_auto_index_policy_id(&req.bucket)?;
        let now = now_ms();

        {
            let _process_guard = self.process_lock.lock();
            let mut epoch_guard = self.policy_gate.write();
            let worker = self.zero_egress_worker();
            let observed = worker.get_policy(&policy_id)?;
            if let Some(prev) = &observed {
                self.check_binding(prev)?;
            }
            let existing_policy = observed.as_ref();
            if let Some(prev) = existing_policy
                && prev.source_bucket != req.bucket
            {
                return Err(auto_index_id_conflict(format!(
                    "policy '{}' is already bound to bucket '{}', not '{}'",
                    policy_id, prev.source_bucket, req.bucket
                )));
            }

            let mut existing_job = worker.get_bucket_job(&req.bucket)?;

            let creation = worker.get_bucket_creation_intent(&req.bucket)?;
            let reserved_name = existing_policy
                .map(|p| p.target_table.as_str())
                .or_else(|| creation.as_ref().map(|intent| intent.target_table.as_str()));
            let target_table = match (reserved_name, req.target_table.as_deref()) {
                (Some(current), Some(requested)) if current != requested => {
                    return Err(auto_index_table_conflict(format!(
                        "bucket '{}' auto-index is already bound to table '{}', cannot rebind to '{}'",
                        req.bucket, current, requested
                    )));
                }
                (Some(name), _) | (None, Some(name)) => name.to_owned(),
                (None, None) => default_bucket_auto_index_table(&req.bucket)?,
            };

            let table_name = TableName::parse(&target_table)?;
            let catalog = self.catalog_port();
            if self.enrolled
                && let (Some(policy), Some(job)) = (existing_policy, existing_job.as_mut())
                && job.owned
                && let super::backfill::BucketBinding::Broken(err) =
                    self.recover_bucket_binding(policy, job)?
            {
                return Err(err);
            }
            let lookup = if self.enrolled {
                catalog
                    .read_bound(&policy_id, &table_name)
                    .map(|r| r.schema)
            } else {
                catalog.get_table_by_name(&table_name)
            };
            let existing_table = match lookup {
                Ok(schema) => Some(schema),
                Err(Error::NotFound) => None,
                Err(err) => return Err(err),
            };

            if existing_job.is_none()
                && creation.is_none()
                && let Some(policy) = existing_policy
            {
                self.require_disabled_reservation(policy)?;
            }
            if existing_job.is_some() && existing_policy.is_none() {
                return Err(Error::conflict(
                    "bucket auto-index deletion must finish before enable",
                ));
            }
            self.check_unshared_bucket_table(&policy_id, &target_table)?;

            match &existing_job {
                Some(job)
                    if existing_table
                        .as_ref()
                        .is_some_and(|schema| schema.id == job.active_table_id)
                        && job.target_table == target_table
                        && job.policy_id == policy_id => {}
                None if existing_table.as_ref().is_none_or(|schema| {
                    creation.as_ref().is_some_and(|intent| {
                        intent.target_table == target_table
                            && intent.incarnation == schema.incarnation
                    })
                }) => {}
                _ => return Err(unowned_table(&target_table)),
            }

            if !req.enabled && existing_job.as_ref().is_some_and(|job| !job.owned) {
                if req.provider_id.is_some() {
                    return Err(unowned_table(&target_table));
                }
                self.remove_bucket_policy(&policy_id, observed, &mut epoch_guard)?;
                worker.delete_bucket_job(&req.bucket)?;
                return self.get_bucket_auto_index(&req.bucket);
            }

            if let Some(job) = &existing_job
                && !job.owned
                && req.provider_id.as_ref().is_some_and(|id| {
                    existing_policy.and_then(|policy| policy.provider_id.as_ref()) != Some(id)
                })
            {
                return Err(unowned_table(&target_table));
            }
            let mut next_policy =
                build_toggle_policy(&policy_id, &target_table, req, existing_policy, now)?;
            if worker.has_source() {
                next_policy.source_owner = Some(self.live_owner(&req.bucket)?);
            }
            let retaining = !req.enabled && req.provider_id.is_none();
            if !retaining
                && let Some(p) = observed.as_ref()
                && let Some(id) = &p.provider_id
                && self
                    .provider(self.provider_account(p)?, id)?
                    .credentials()
                    .is_some()
            {
                return Err(Error::Unauthorized);
            }
            let etag = self.bind_provider(&mut next_policy, retaining)?;
            let new_fp = next_policy.provider_fingerprint();
            if let Some(job) = &existing_job
                && !job.owned
                && new_fp != job.active_provider_fingerprint
            {
                return Err(unowned_table(&target_table));
            }

            if !req.enabled {
                // Disabling stops ingest & backfill while keeping the index and table intact.
                if let Some(job) = existing_job.as_mut() {
                    job.updated_at_ms = now;
                    worker.put_bucket_policy_and_job(&next_policy, job, observed.as_ref())?;
                } else if existing_policy.is_none() && creation.is_none() {
                    worker.put_disabled_bucket_reservation(&next_policy)?;
                } else {
                    worker.replace_policy(&next_policy, observed.as_ref())?;
                }
                *epoch_guard = epoch_guard.saturating_add(1);
                self.policy_epoch.store(*epoch_guard, Ordering::Release);
            } else {
                let job = match existing_job {
                    None => {
                        let gen0 = TableGeneration {
                            n: 0,
                            provider_fingerprint: new_fp.clone(),
                            activated_at_ms: None,
                        };
                        let intent = match creation {
                            Some(intent)
                                if intent.target_table == target_table
                                    && intent.provider_fingerprint == new_fp =>
                            {
                                intent
                            }
                            Some(_) => {
                                return Err(Error::conflict(
                                    "retry bucket creation with its original table and provider",
                                ));
                            }
                            None => {
                                let intent = BucketAutoIndexCreationIntent {
                                    target_table: target_table.clone(),
                                    incarnation: allocate_table_incarnation(),
                                    provider_fingerprint: new_fp.clone(),
                                };
                                worker.put_bucket_creation_intent(&req.bucket, &intent)?;
                                intent
                            }
                        };
                        if self.enrolled {
                            worker.replace_policy(&next_policy, observed.as_ref())?;
                            *epoch_guard = epoch_guard.saturating_add(1);
                            self.policy_epoch.store(*epoch_guard, Ordering::Release);
                            self.finish_initial_create(&next_policy, &intent)?;
                            self.wake_signal.wake();
                            return self.get_bucket_auto_index(&req.bucket);
                        }
                        let active_schema = match existing_table {
                            Some(schema) => schema,
                            None => {
                                let owner_ns = self.provider_account(&next_policy)?;
                                let mut spec = TableSpec::from(default_rag_table_schema(
                                    TableId(1),
                                    &next_policy,
                                    owner_ns,
                                    etag,
                                    0,
                                )?);
                                spec.incarnation = intent.incarnation;
                                catalog.create_bound_table(&spec, &gen0, &|| {
                                    self.generation_activation_time()
                                })?
                            }
                        };
                        let activated_at = catalog
                            .get_table_generation(active_schema.id)?
                            .and_then(|meta| meta.activated_at_ms)
                            .ok_or_else(|| Error::corruption(
                                "committed initial generation is missing durable activation timestamp",
                            ))?;
                        Self::fresh_job(&next_policy, active_schema.id, activated_at, now)
                    }
                    Some(mut job) => {
                        let same_pending = job
                            .pending_generation
                            .as_ref()
                            .is_some_and(|pending| pending.provider_fingerprint == new_fp);
                        if !same_pending {
                            let next_gen = if let Some(abandoned) = job.pending_generation.take() {
                                job.retiring_generations.push(RetiringGeneration {
                                    generation: abandoned.generation,
                                    table_id: abandoned.table_id,
                                    activated_at: None,
                                    state: GenerationRetirement::Pending,
                                    owned: true,
                                    swapped_at_ms: now,
                                    drain_until_ms: now,
                                });
                                abandoned.generation.saturating_add(1)
                            } else {
                                job.retiring_generations
                                    .iter()
                                    .map(|retiring| retiring.generation)
                                    .fold(job.active_generation, u64::max)
                                    .saturating_add(1)
                            };
                            if new_fp != job.active_provider_fingerprint {
                                if job.retiring_generations.len() >= MAX_BUCKET_GENERATION_HISTORY {
                                    return Err(Error::ResourceExhausted(
                                        "bucket auto-index generation history is full".into(),
                                    ));
                                }
                                if self.enrolled {
                                    worker.put_bucket_policy_and_job(
                                        &next_policy,
                                        &job,
                                        observed.as_ref(),
                                    )?;
                                    *epoch_guard = epoch_guard.saturating_add(1);
                                    self.policy_epoch.store(*epoch_guard, Ordering::Release);
                                    self.prepare_pending(&next_policy, &mut job)?;
                                    self.wake_signal.wake();
                                    return self.get_bucket_auto_index(&req.bucket);
                                }
                                let next_meta = TableGeneration {
                                    n: next_gen,
                                    provider_fingerprint: new_fp.clone(),
                                    activated_at_ms: None,
                                };
                                let owner_ns = self.provider_account(&next_policy)?;
                                let spec = TableSpec::from(default_rag_table_schema(
                                    TableId(1),
                                    &next_policy,
                                    owner_ns,
                                    etag,
                                    next_gen,
                                )?);
                                let hidden =
                                    catalog.create_hidden_generation_table(&spec, &next_meta)?;
                                job.pending_generation = Some(PendingGeneration {
                                    generation: next_gen,
                                    table_id: hidden.id,
                                    provider_fingerprint: new_fp,
                                    cursor_after_key: None,
                                    indexed: 0,
                                    pending: 0,
                                    failed: 0,
                                });
                            }
                        }
                        job.updated_at_ms = now;
                        job
                    }
                };
                self.check_binding(&next_policy)?;
                worker.put_bucket_policy_and_job(&next_policy, &job, observed.as_ref())?;
                *epoch_guard = epoch_guard.saturating_add(1);
                self.policy_epoch.store(*epoch_guard, Ordering::Release);
                self.wake_signal.wake();
            }
        }

        self.get_bucket_auto_index(&req.bucket)
    }

    /// Inspect bucket auto-index status, active generation, progress, and `other_policies`.
    pub fn get_bucket_auto_index(&self, bucket: &str) -> Result<BucketAutoIndexStatus> {
        validate_bucket_name(bucket)?;
        let policy_id = bucket_auto_index_policy_id(bucket)?;
        let evidence = self
            .zero_egress_worker()
            .metadata_snapshot()?
            .read_bucket_status(bucket, &policy_id)?;
        let other_policies = evidence.other_policies;
        let toggle_policy = evidence.toggle_policy;
        let job = evidence.job;
        let stats = evidence.stats;
        let has_reservation = evidence.has_disabled_reservation;

        if let Some(policy) = &toggle_policy {
            self.check_binding(policy)?;
        }

        let Some(policy) = toggle_policy else {
            return Ok(BucketAutoIndexStatus {
                revision: 0,
                incarnation: None,
                bucket: bucket.to_owned(),
                policy_id,
                enabled: false,
                target_table: default_bucket_auto_index_table(bucket)?,
                provider_id: None,
                include_prefixes: Vec::new(),
                include_suffixes: Vec::new(),
                max_object_bytes: DEFAULT_MAX_BYTES,
                state: BucketAutoIndexPhase::Disabled,
                indexed: 0,
                pending: 0,
                failed: 0,
                generation: 0,
                provider_fingerprint: String::new(),
                last_reconciled_ms: None,
                other_policies,
            });
        };
        let (state, indexed, pending, failed, generation, provider_fingerprint, last_reconciled_ms) =
            match job {
                Some(ref j) => {
                    let (indexed, pending, failed, state) = if !policy.enabled {
                        (
                            j.backfill_indexed.max(stats.indexed_objects),
                            0,
                            j.backfill_failed.max(stats.failed_events),
                            BucketAutoIndexPhase::Disabled,
                        )
                    } else if let Some(ref pg) = j.pending_generation {
                        (
                            pg.indexed,
                            pg.pending,
                            pg.failed,
                            BucketAutoIndexPhase::Reindexing,
                        )
                    } else if !j.backfill_done {
                        (
                            j.backfill_indexed,
                            j.backfill_pending,
                            j.backfill_failed,
                            BucketAutoIndexPhase::Backfilling,
                        )
                    } else if stats.dlq_count > 0 && stats.indexed_objects == 0 {
                        (
                            stats.indexed_objects,
                            0,
                            stats.failed_events.max(j.backfill_failed),
                            BucketAutoIndexPhase::Error,
                        )
                    } else {
                        (
                            j.backfill_indexed.max(stats.indexed_objects),
                            0,
                            stats.failed_events.max(j.backfill_failed),
                            BucketAutoIndexPhase::Ready,
                        )
                    };
                    (
                        state,
                        indexed,
                        pending,
                        failed,
                        j.active_generation,
                        j.active_provider_fingerprint.clone(),
                        j.last_reconciled_ms,
                    )
                }
                None => {
                    if policy.enabled || !has_reservation {
                        return Err(unowned_table(&policy.target_table));
                    }
                    (
                        BucketAutoIndexPhase::Disabled,
                        stats.indexed_objects,
                        0,
                        stats.failed_events,
                        0,
                        policy.provider_fingerprint(),
                        None,
                    )
                }
            };

        let binding = policy
            .binding
            .as_ref()
            .ok_or_else(|| Error::corruption("missing Auto-RAG policy binding"))?;
        Ok(BucketAutoIndexStatus {
            revision: binding.revision,
            incarnation: Some(binding.incarnation),
            bucket: bucket.to_owned(),
            policy_id: policy.policy_id,
            enabled: policy.enabled,
            target_table: policy.target_table,
            provider_id: policy.provider_id,
            include_prefixes: policy.include_prefixes,
            include_suffixes: policy.include_suffixes,
            max_object_bytes: policy.max_object_bytes,
            state,
            indexed,
            pending,
            failed,
            generation,
            provider_fingerprint,
            last_reconciled_ms,
            other_policies,
        })
    }

    /// Delete the bucket's toggle-owned policy, metadata, manifests, and bound generation tables.
    ///
    /// Never modifies or deletes caller-ID policies (`other_policies`).
    pub fn delete_bucket_auto_index(&self, bucket: &str) -> Result<()> {
        let policy_id = bucket_auto_index_policy_id(bucket)?;
        let _process_guard = self.process_lock.lock();
        let mut epoch_guard = self.policy_gate.write();
        let worker = self.zero_egress_worker();

        let existing = worker.get_policy(&policy_id)?;
        if let Some(prev) = &existing
            && prev.source_bucket != bucket
        {
            return Err(auto_index_id_conflict(format!(
                "policy '{}' belongs to bucket '{}', not '{}'",
                policy_id, prev.source_bucket, bucket
            )));
        }
        if let Some(policy) = &existing {
            self.check_binding(policy)?;
        }
        let mut job = worker.get_bucket_job(bucket)?;
        let mut creation = worker.get_bucket_creation_intent(bucket)?;
        if self.enrolled
            && let (Some(policy), Some(intent)) = (&existing, &creation)
        {
            let name = TableName::parse(&intent.target_table)?;
            match self.catalog_port().read_bound(&policy_id, &name) {
                Ok(reply)
                    if reply
                        .binding
                        .as_ref()
                        .is_some_and(|r| r.policy_id == policy_id)
                        && reply.schema.incarnation == intent.incarnation =>
                {
                    self.finish_initial_create(policy, intent)?;
                    job = worker.get_bucket_job(bucket)?;
                    creation = None;
                }
                Ok(_) | Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
        }
        if existing.is_none() && job.is_none() && creation.is_none() {
            return Err(Error::NotFound);
        }

        if let Some(job) = &job
            && !job.owned
        {
            return Err(unowned_table(&job.target_table));
        }
        let catalog = self.catalog_port();
        if let Some(job) = &mut job {
            self.check_unshared_bucket_table(&policy_id, &job.target_table)?;
            if self.enrolled
                && let Some(policy) = &existing
                && let super::backfill::BucketBinding::Broken(err) =
                    self.recover_bucket_binding(policy, job)?
            {
                return Err(err);
            }
            if existing.is_some() {
                match catalog.get_table_by_id(job.active_table_id) {
                    Ok(_) => validate_bucket_table_binding(&catalog, job)?,
                    Err(Error::NotFound) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        if let Some(job) = &mut job {
            self.drain_retired_generations(job, u64::MAX)?;
            if job
                .retiring_generations
                .iter()
                .any(|retired| retired.owned && retired.state != GenerationRetirement::Dropped)
            {
                return Err(Error::conflict(
                    "bucket auto-index has generations awaiting retirement",
                ));
            }
        }
        if let Some(policy) = &existing {
            if job.is_none() && creation.is_none() {
                self.require_disabled_reservation(policy)?;
            }
            self.remove_bucket_policy(&policy_id, existing, &mut epoch_guard)?;
        }
        if let Some(job) = job {
            if self.enrolled {
                return self.finish_deletion(&job);
            }
            if let Some(pending) = &job.pending_generation {
                match catalog.delete_hidden_generation_table(pending.table_id) {
                    Ok(()) | Err(Error::NotFound) => {}
                    Err(err) => return Err(err),
                }
            }
            match catalog.delete_table(job.active_table_id) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
            worker.delete_bucket_job(bucket)?;
        } else if let Some(intent) = creation {
            let name = TableName::parse(&intent.target_table)?;
            if self.enrolled {
                // A committed create above was first converted to a durable job.
                // A reservation alone never authorizes deleting a local table.
                return worker.delete_bucket_creation_intent(bucket);
            }
            match catalog.get_table_by_name(&name) {
                Ok(schema) if schema.incarnation == intent.incarnation => {
                    self.check_unshared_bucket_table(&policy_id, &intent.target_table)?;
                    match catalog.delete_table(schema.id) {
                        Ok(()) | Err(Error::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
                Ok(_) | Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
            worker.delete_bucket_creation_intent(bucket)?;
        }
        Ok(())
    }

    pub(crate) fn check_unshared_bucket_table(&self, policy_id: &str, name: &str) -> Result<()> {
        if !self
            .zero_egress_worker()
            .metadata_snapshot()?
            .is_table_unshared(policy_id, name)?
        {
            return Err(unowned_table(name));
        }
        Ok(())
    }
}

fn validate_bucket_table_binding(
    catalog: &AutoRagCatalog<'_>,
    job: &BucketAutoIndexJobRecord,
) -> Result<()> {
    let name = TableName::parse(&job.target_table)?;
    match catalog.get_table_by_name(&name) {
        Ok(schema) if schema.id == job.active_table_id => Ok(()),
        Ok(_) | Err(Error::NotFound) => Err(unowned_table(&job.target_table)),
        Err(err) => Err(err),
    }
}

pub(super) fn unowned_table(name: &str) -> Error {
    auto_index_table_conflict(format!(
        "target table '{name}' has no exclusive bucket auto-index binding"
    ))
}
