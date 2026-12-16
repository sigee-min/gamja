//! The bucket reservation is the durable recovery index. Its matching
//! policy image stays invisible at the metadata authority until decision.
use super::*;
use model::time::now_ms;
use table::auto_rag::{IndexImage, default_rag_table_schema};

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    Parent,
    Image,
    Installed,
    Projected,
    Released,
    Settled,
}
#[cfg(test)]
std::thread_local! { pub(crate) static CUT: std::cell::Cell<Option<Cut>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
fn interrupt(point: Cut) {
    if CUT.get() == Some(point) {
        CUT.set(None);
        std::panic::panic_any(point);
    }
}

use crate::table_runtime::{AgentAutoRagRpc, AutoRagRuntime};
use contracts::{
    auto_rag::PutBucketAutoIndexReq,
    stack_rpc::mutation::MutationContext,
    table::{
        TableGeneration, TableName, allocate_table_incarnation,
        ddl_publication::{Change, DirectDdlStore, Plan as Ddl},
    },
};

pub(super) struct IndexOwner {
    tables: Arc<MicroStoreTableRouter>,
    image: Option<IndexImage>,
}

impl IndexOwner {
    pub(super) fn verify_adoption(&self, d: &Descriptor, c: &Container) -> Result<()> {
        let tables = &self.tables;
        let instance = c.bucket_instance();
        if d.intent.mutation != Mutation::Create
            || owner_source(tables).verified_owner(&c.name, instance)?
                != Some((d.intent.target.account.clone(), instance))
        {
            return Err(Error::Unauthorized);
        }
        Publications::new(tables.clone())
            .verify_adoption(d)
            .map_err(|_| Error::Unauthorized)
    }

    pub(super) fn runtime(&self) -> Result<Arc<AutoRagRuntime>> {
        if !self.tables.owns_local_ddl() {
            return Err(contracts::auto_rag::auto_index_unsupported_topology());
        }
        Ok(AgentAutoRagRpc::new(self.tables.clone())
            .authority_engine()?
            .auto_rag()
            .clone())
    }
    pub(super) fn stage(
        &self,
        worker: &table::auto_rag::AutoRagWorker,
        p: &Preparation,
    ) -> Result<()> {
        #[cfg(test)]
        interrupt(Cut::Parent);
        let image = self.image.as_ref().ok_or_else(changed)?;
        let name = p.descriptor.intent.name.as_str();
        self.runtime()?.check_unshared_bucket_table(
            &contracts::auto_rag::bucket_auto_index_policy_id(name)?,
            image
                .next
                .as_ref()
                .or(image.observed.as_ref())
                .ok_or_else(changed)?
                .target_table
                .as_str(),
        )?;
        let raw = encode(p)?;
        worker.stage_index(name, &ChunkId::from_bytes(&raw).0, image)?;
        #[cfg(test)]
        interrupt(Cut::Image);
        if let Some(plan) = &image.ddl {
            self.tables
                .embedded_publication(plan.schema.id)?
                .stage_ddl(plan, p.decision, &raw)?;
        }
        Ok(())
    }

    pub(super) fn settle(
        &self,
        worker: &table::auto_rag::AutoRagWorker,
        p: &Preparation,
        outcome: Outcome,
    ) -> Result<()> {
        let raw = encode(p)?;
        let attempt = ChunkId::from_bytes(&raw).0;
        let name = p.descriptor.intent.name.as_str();
        let Some(image) = worker.staged_index(name, &attempt)? else {
            return Ok(());
        };
        if ChunkId::from_bytes(&image.encode()?).0 != p.descriptor.owner_digest {
            return Err(changed());
        }
        if let Some(plan) = &image.ddl {
            let owner = self.tables.embedded_publication(plan.schema.id)?;
            if outcome == Outcome::Commit && image.next.is_some() {
                // Keep name and id fenced until the policy and job are installed.
                // The durable stage blocks work and supplies the same plan on restart.
                owner.install_index(plan, p.decision, &raw)?;
                #[cfg(test)]
                interrupt(Cut::Installed);
                worker.project_index(name, &attempt, &image)?;
                #[cfg(test)]
                interrupt(Cut::Projected);
                owner.release_index(plan, p.decision, &raw)?;
                #[cfg(test)]
                interrupt(Cut::Released);
            } else {
                owner.settle_ddl(plan, p.decision, &raw, outcome)?;
            }
        } else if outcome == Outcome::Commit && image.next.is_some() {
            worker.project_index(name, &attempt, &image)?;
        }
        worker.release_index(
            name,
            &attempt,
            if outcome == Outcome::Commit && image.next.is_none() {
                image.observed.as_ref()
            } else {
                None
            },
        )?;
        #[cfg(test)]
        interrupt(Cut::Settled);
        Ok(())
    }

    fn plan_generation(&self, image: &mut IndexImage) -> Result<()> {
        let policy = image
            .next
            .as_ref()
            .or(image.observed.as_ref())
            .ok_or_else(changed)?;
        let name = TableName::parse(&policy.target_table)?;
        let now = now_ms();
        let current = self.tables.get_table_schema_by_name(&name);
        let (schema, change) = match (&image.prior_job, current) {
            (None, Err(Error::NotFound)) if image.observed.as_ref().is_none_or(|p| !p.enabled) => {
                if !policy.enabled {
                    return Ok(());
                }
                let mut schema =
                    default_rag_table_schema(self.tables.next_index_table_id()?, policy)?;
                schema.incarnation = allocate_table_incarnation();
                image.job = Some(AutoRagRuntime::fresh_job(policy, schema.id, now, now));
                (
                    schema,
                    Change::CreateIndex(TableGeneration {
                        n: 0,
                        provider_fingerprint: policy.provider_fingerprint(),
                        activated_at_ms: Some(now),
                    }),
                )
            }
            (Some(job), Ok(schema))
                if job.owned
                    && job.policy_id == policy.policy_id
                    && job.bucket == policy.source_bucket
                    && job.target_table == schema.name
                    && job.active_table_id == schema.id
                    && job.pending_generation.is_none()
                    && job.retiring_generations.is_empty() =>
            {
                let generation = self
                    .tables
                    .get_table_generation(schema.id)?
                    .ok_or_else(changed)?;
                if generation.n != job.active_generation
                    || generation.provider_fingerprint != job.active_provider_fingerprint
                    || policy.provider_fingerprint() != job.active_provider_fingerprint
                {
                    return Err(changed());
                }
                if image.next.is_some() {
                    table::auto_rag::validate_rag_target(&schema, policy)?;
                    image.job = Some(job.clone());
                    (schema, Change::RetainIndex)
                } else {
                    (schema, Change::Delete)
                }
            }
            (_, Err(e)) if !matches!(e, Error::NotFound) => return Err(e),
            _ => return Err(changed()),
        };
        image.ddl = Some(Ddl {
            schema,
            change,
            transition_ms: now,
        });
        Ok(())
    }
}

impl<'a> Buckets<'a> {
    pub(crate) fn with_indexes(mut self, tables: Arc<MicroStoreTableRouter>) -> Self {
        self.index = Some(IndexOwner {
            tables,
            image: None,
        });
        self
    }

    pub(crate) fn index_plan(
        mut self,
        scope: &Scope<'_>,
        intent: &Intent,
        context: &MutationContext,
        request: Option<&PutBucketAutoIndexReq>,
    ) -> Result<Self> {
        let id = context
            .dependencies
            .get("bucket")
            .ok_or(Error::Unauthorized)?;
        let (epoch, record, bound) = self.catalog.parent(scope, intent, id)?;
        if !bound && intent.mutation != Mutation::Create {
            return Err(Error::Unauthorized);
        }
        let instance = record.container.bucket_instance();
        context.check_bucket_binding(instance)?;
        let index = self.index.as_mut().ok_or_else(changed)?;
        let runtime = index.runtime()?;
        let owner = ChunkId::from_bytes(&encode(&(
            &intent.target,
            &intent.address,
            scope.region,
            instance.id(),
            instance.owner_generation,
        ))?)
        .0;
        let (observed, next) = runtime.plan_index(context, request, &owner)?;
        let mut image = IndexImage {
            owner,
            observed,
            next,
            prior_job: runtime.with_index_owner(false, |w| w.get_bucket_job(&context.name))?,
            job: None,
            ddl: None,
        };
        index.plan_generation(&mut image)?;
        let descriptor = Descriptor {
            intent: intent.clone(),
            region: scope.region.into(),
            incarnation: PhysicalId(instance.id()),
            owner_digest: ChunkId::from_bytes(&image.encode()?).0,
        };
        index.image = Some(image);
        self.plan = Some(Plan {
            descriptor,
            record,
            epoch,
            actions: vec![],
        });
        Ok(self)
    }
}
