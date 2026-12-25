//! The replicated policy and job record the requested provider and expected
//! generation before the RPC. Only the controller assigns ids and activation times.
use super::AutoRagRuntime;
use contracts::{
    auto_rag::{
        AutoRagPolicy, BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord,
        GenerationRetirement, PendingGeneration,
    },
    table::{RagBinding, TableId, TableName, TableSpec},
};
use model::{Error, Result, time::now_ms};
use table::auto_rag::default_rag_table_schema;

impl AutoRagRuntime {
    fn provision(&self, policy: &AutoRagPolicy, n: u64, incarnation: u64) -> Result<RagBinding> {
        let owner_ns = self.provider_account(policy)?;
        let mut schema = TableSpec::from(default_rag_table_schema(
            TableId(1),
            policy,
            owner_ns,
            self.provider_version(policy)?,
            n,
        )?);
        schema.incarnation = incarnation;
        let reply =
            self.catalog_port()
                .create_generation(&transport::CreateBoundRagGeneration {
                    policy_id: policy.policy_id.clone(),
                    generation: n,
                    provider_fingerprint: policy.provider_fingerprint(),
                    schema,
                })?;
        reply
            .binding
            .filter(|row| {
                row.policy_id == policy.policy_id
                    && row.table_name == policy.target_table
                    && row.slots().any(|g| {
                        g.table_id == reply.schema.id
                            && g.generation == n
                            && g.provider_fingerprint == policy.provider_fingerprint()
                    })
            })
            .ok_or_else(|| Error::conflict("controller generation changed"))
    }

    /// Finalize an initial bucket Auto-Index table creation without locking `policy_gate`.
    /// Callers must already hold a `policy_gate` read or write guard.
    pub(super) fn finish_initial_create(
        &self,
        policy: &AutoRagPolicy,
        intent: &BucketAutoIndexCreationIntent,
    ) -> Result<()> {
        self.check_binding(policy)?;
        if intent.target_table != policy.target_table
            || intent.provider_fingerprint != policy.provider_fingerprint()
        {
            return Err(Error::conflict("initial generation intent changed"));
        }
        let row = self.provision(policy, 0, intent.incarnation)?;
        if row.active.generation != 0 {
            return Err(Error::conflict("initial generation changed"));
        }
        let at = row
            .active
            .activated_at_ms
            .ok_or_else(|| Error::corruption("missing initial activation"))?;
        let job = Self::fresh_job(policy, row.active.table_id, at, now_ms());
        self.zero_egress_worker()
            .put_bucket_policy_and_job(policy, &job, Some(policy))
    }

    pub(super) fn finish_initial_create_fenced(
        &self,
        policy: &AutoRagPolicy,
        intent: &BucketAutoIndexCreationIntent,
        expected_epoch: u64,
    ) -> Result<()> {
        if *self.policy_gate.read() != expected_epoch {
            return Err(Error::conflict("policy changed during creation recovery"));
        }
        self.finish_initial_create(policy, intent)
    }

    pub(super) fn step_creations_slice(
        &self,
        budget: &mut super::reconcile::RepairBudget,
        share: usize,
    ) -> Result<usize> {
        let worker = self.zero_egress_worker();
        self.step_discovery_lane(
            super::reconcile::DiscoveryLaneKind::Creations,
            budget,
            share,
            |after, ask| worker.list_policies_page(after, ask),
            |p| p.enabled && contracts::auto_rag::is_bucket_auto_index_policy_id(&p.policy_id),
            |policy| {
                let Some(intent) = worker.get_bucket_creation_intent(&policy.source_bucket)? else {
                    return Ok(0);
                };
                let expected_epoch = *self.policy_gate.read();
                let Some(current) = self.get_policy(&policy.policy_id)? else {
                    return Ok(0);
                };
                if !current.enabled
                    || current.source_bucket != policy.source_bucket
                    || current.target_table != policy.target_table
                    || current.binding != policy.binding
                {
                    return Ok(0);
                }
                self.finish_initial_create_fenced(&current, &intent, expected_epoch)?;
                Ok(1)
            },
        )
    }

    pub(super) fn prepare_pending(
        &self,
        policy: &AutoRagPolicy,
        job: &mut BucketAutoIndexJobRecord,
    ) -> Result<()> {
        let fp = policy.provider_fingerprint();
        if !policy.enabled || job.pending_generation.is_some() {
            return Ok(());
        }
        // A provider replacement may have abandoned staging. Its id is still
        // checkpointed until the controller and local cleanup both complete.
        if job
            .retiring_generations
            .iter()
            .any(|r| r.activated_at.is_none() && r.state != GenerationRetirement::Dropped)
        {
            self.drain_retired_generations(job, now_ms())?;
        }
        if fp == job.active_provider_fingerprint {
            return Ok(());
        }
        let n = job
            .retiring_generations
            .iter()
            .map(|r| r.generation)
            .fold(job.active_generation, u64::max)
            .checked_add(1)
            .ok_or_else(|| Error::conflict("generation exhausted"))?;
        let row = self.provision(policy, n, 0)?;
        let pending = row
            .pending
            .filter(|p| p.generation == n && row.active.table_id == job.active_table_id)
            .ok_or_else(|| Error::conflict("unexpected pending generation"))?;
        job.pending_generation = Some(PendingGeneration {
            generation: n,
            table_id: pending.table_id,
            provider_fingerprint: fp,
            cursor_after_key: None,
            indexed: 0,
            pending: 0,
            failed: 0,
        });
        self.zero_egress_worker().put_bucket_job(job)
    }

    pub(super) fn controller_binding(&self, job: &BucketAutoIndexJobRecord) -> Result<RagBinding> {
        let reply = self
            .catalog_port()
            .read_bound(&job.policy_id, &TableName::parse(&job.target_table)?)?;
        reply
            .binding
            .filter(|r| {
                r.policy_id == job.policy_id
                    && r.table_name == job.target_table
                    && r.active.table_id == reply.schema.id
            })
            .ok_or_else(|| Error::conflict("bucket generation ownership changed"))
    }

    pub(super) fn finish_deletion(&self, job: &BucketAutoIndexJobRecord) -> Result<()> {
        let catalog = self.catalog_port();
        if let Some(p) = &job.pending_generation {
            catalog.drop_generation(&job.policy_id, p.generation)?;
            match catalog.delete_hidden_generation_table(p.table_id) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        catalog.drop_generation(&job.policy_id, job.active_generation)?;
        match catalog.delete_table(job.active_table_id) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        self.zero_egress_worker().delete_bucket_job(&job.bucket)
    }
}
