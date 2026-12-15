use super::*;
use crate::table_runtime::auto_rag::AutoRagRuntime;
use contracts::auto_rag::{
    SourceOwner, bucket_auto_index_policy_id, is_bucket_auto_index_policy_id,
    rpc::{RecoveryReview, RecoveryWrite},
};

impl AutoRagRuntime {
    pub(in crate::table_runtime::auto_rag) fn live_owner(
        &self,
        bucket: &str,
    ) -> Result<SourceOwner> {
        let reader = self.reader.load_full().ok_or(Error::Unauthorized)?;
        let (account, instance) = reader.verified_owner(bucket)?.ok_or(Error::Unauthorized)?;
        SourceOwner::verified(account, instance)
    }

    pub(in crate::table_runtime::auto_rag) fn check_binding(
        &self,
        policy: &AutoRagPolicy,
    ) -> Result<()> {
        if policy.source_owner.is_some() {
            policy.check_source(&self.live_owner(&policy.source_bucket)?)?;
        } else if self.zero_egress_worker().has_source() {
            return Err(Error::conflict("Auto-RAG source binding required"));
        }
        Ok(())
    }
}

impl AgentAutoRagRpc {
    // Keep the exact preimage digest local. A new scan or a restart invalidates outstanding tickets.
    pub(super) fn preflight(&self, rt: &AutoRagRuntime) -> Result<AutoRagRpcResp> {
        let mut tickets = HashMap::new();
        let mut reports = Vec::new();
        for snapshot in rt.zero_egress_worker().credential_preflight()? {
            let ticket = contracts::Ulid::try_new().map_err(Error::backend)?;
            reports.push(RecoveryReview {
                ticket,
                record: snapshot.0.clone(),
            });
            tickets.insert(ticket, snapshot);
        }
        *self.reviews.lock() = tickets;
        Ok(AutoRagRpcResp::Preflight(reports))
    }

    pub(super) fn rebind(
        &self,
        rt: &AutoRagRuntime,
        id: &str,
        write: RecoveryWrite,
    ) -> Result<AutoRagRpcResp> {
        let (record, digest, observed) = self
            .reviews
            .lock()
            .remove(&write.review.ticket)
            .ok_or_else(|| Error::conflict("repeat Auto-RAG preflight"))?;
        if record != write.review.record || !self.table_router.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        let _process = rt.process_lock.lock();
        let mut epoch = rt.policy_gate.write();
        let worker = rt.zero_egress_worker();
        let (mut plan, spec) = worker.plan_rebind(id, digest, &write)?;
        plan.check_source(&rt.live_owner(&plan.source_bucket)?)?;
        if let Some(spec) = spec {
            rt.install_provider(&write.source.account_id, spec)?;
        }
        if is_bucket_auto_index_policy_id(id) {
            let trusted = rt.trusted_legacy_policy(&plan, None)?;
            if trusted.provider_id != plan.provider_id {
                return Err(Error::Unauthorized);
            }
            plan = trusted;
        }
        let bucket = &plan.source_bucket;
        let reserved = is_bucket_auto_index_policy_id(id);
        if reserved
            && (rt.enrolled
                || bucket_auto_index_policy_id(bucket)? != id
                || observed.as_ref().is_some_and(|job| {
                    job.bucket != *bucket
                        || job.policy_id != id
                        || job.target_table != record.target_table
                        || job.pending_generation.is_some()
                        || !job.retiring_generations.is_empty()
                })
                || worker.get_bucket_job(bucket)? != observed
                || worker.get_bucket_creation_intent(bucket)?.is_some())
        {
            return Err(Error::conflict(
                "bucket Auto-Index recovery prerequisites changed",
            ));
        }
        let check = || plan.check_source(&rt.live_owner(bucket)?);
        check()?;
        let catalog = rt.catalog_port();
        match catalog.get_table_by_name(&TableName::parse(&plan.target_table)?) {
            Err(Error::NotFound) => {}
            Ok(_) => return Err(Error::conflict("recovery requires a fresh Auto-RAG table")),
            Err(err) => return Err(err),
        }
        let mut spec = TableSpec::from(table::auto_rag::default_rag_table_schema(
            TableId(1),
            &plan,
        )?);
        spec.incarnation = contracts::table::allocate_table_incarnation();
        let generation = TableGeneration {
            n: 0,
            provider_fingerprint: plan.provider_fingerprint(),
            activated_at_ms: None,
        };
        let schema =
            catalog.create_bound_table(&spec, &generation, &|| rt.generation_activation_time())?;
        if schema.incarnation != spec.incarnation {
            return Err(Error::conflict("recovery target changed"));
        }
        let job = if reserved {
            let activated = catalog
                .get_table_generation(schema.id)?
                .and_then(|g| g.activated_at_ms)
                .ok_or_else(|| Error::conflict("missing generation activation"))?;
            Some(AutoRagRuntime::fresh_job(
                &plan,
                schema.id,
                activated,
                model::time::now_ms(),
            ))
        } else {
            None
        };
        check()?;
        worker.commit_rebind(
            digest,
            &plan,
            write.credentials,
            observed.as_ref(),
            job.as_ref(),
        )?;
        *epoch = epoch.saturating_add(1);
        rt.policy_epoch.store(*epoch, Ordering::Release);
        drop(epoch);
        drop(_process);
        self.notify_policy_change();
        Ok(AutoRagRpcResp::Unit)
    }
}
