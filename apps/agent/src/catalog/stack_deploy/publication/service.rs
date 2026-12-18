//! Only service mTLS routes reach this adapter. The agent owns every plan.
use super::Publications;
use crate::catalog::Catalog;
use contracts::{
    stack_rpc::mutation::{
        Action, Effect, Kind, LiveBinding, ServiceCall, ServiceOwner, ServiceReply,
    },
    table::{TableName, ddl_publication::Change, is_platform_table_name},
};
use model::{Error, Result};
use sqs::{SqsEngine, catalog::QueueChange};
use stack::{
    engine::{Digest, PhysicalId, PhysicalName, ResourceAddr, ResourceKind, StateError},
    publication::{
        Caller, Intent, Mutation, Scope,
        table::{CatalogRequest, physical_id},
    },
};
use std::sync::Arc;

pub struct Owners {
    pub registry: Publications,
    pub rdb: Arc<rdb::RdbEngine>,
    #[cfg(test)]
    pub before_drop_step: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    pub queues: Arc<SqsEngine>,
    pub catalog: Arc<Catalog>,
}

fn unknown(_: StateError) -> Error {
    Error::outcome_unknown("stack publication was not confirmed")
}

impl From<super::PublicationFailure> for Error {
    fn from(failure: super::PublicationFailure) -> Self {
        match failure {
            super::PublicationFailure::FunctionRejected => {
                Error::conflict("function publication rejected")
            }
            // Same public denial as the authorization deadline recheck.
            super::PublicationFailure::Denied
            | super::PublicationFailure::SecondBoundaryExpired => Error::Unauthorized,
            super::PublicationFailure::Unconfirmed(error) => unknown(error),
        }
    }
}

impl Publications {
    /// Pin the private incarnation that authenticated this exact envelope.
    /// Keep it out of the signed request and every durable owner descriptor.
    pub(in crate::catalog::stack_deploy) fn admit(
        &self,
        scope: &Scope<'_>,
        session: contracts::stack_rpc::publication::SigningSession,
        c: &MutationContext,
        intent: &Intent,
    ) -> Result<(super::Lease, Option<super::Receipt>)> {
        let db = self.db(scope, intent).map_err(unknown)?;
        let header = self.header(&db).map_err(unknown)?;
        if c.action != Action::Recover && header.require_apply().is_err() {
            return Err(Error::Unauthorized);
        }
        // Apply can prune. Destroy can recover and retire but cannot create or update.
        if header.destroy && matches!(c.action, Action::Create | Action::Update(_)) {
            return Err(Error::Unauthorized);
        }
        let lease = self.verify_lease(scope, session, &intent.target, &c.lease, &header)?;
        let prior = self
            .replay_at(scope, &lease, intent, &db, &header)
            .map_err(unknown)?;
        Ok((lease, prior))
    }

    fn verify_lease(
        &self,
        scope: &Scope<'_>,
        session: contracts::stack_rpc::publication::SigningSession,
        target: &super::StackTarget,
        public: &super::Lease,
        header: &super::Header,
    ) -> Result<super::Lease> {
        let Caller::Gateway {
            account,
            arn,
            userid,
        } = scope.principal
        else {
            return Err(Error::Unauthorized);
        };
        let live = header.lease.as_ref().ok_or(Error::Unauthorized)?;
        let now = self.0.router.decision_clock.now_ms();
        if live.holder != public.holder || now >= live.expires_at_ms || now >= public.expires_at_ms
        {
            return Err(Error::Unauthorized);
        }
        contracts::stack_rpc::publication::Publication {
            session,
            account,
            arn,
            userid,
            region: scope.region,
            target,
            destroy: header.destroy,
        }
        .verify(public, &live.token)?;
        let mut lease = live.clone();
        lease.expires_at_ms = lease.expires_at_ms.min(public.expires_at_ms);
        Ok(lease)
    }
}

impl Owners {
    fn observe<C, T>(
        &self,
        e: contracts::stack_rpc::mutation::Evaluated<C>,
        inputs: impl FnOnce(&C) -> (&super::StackTarget, &super::Lease),
        spec: contracts::table::EnsurePlatformTableSpec,
        read: impl FnOnce(&C, &super::Db<'_>, contracts::table::TableId) -> Result<T>,
    ) -> Result<T> {
        let (target, public) = inputs(&e.context);
        if e.account != target.account
            || e.userid.is_empty()
            || contracts::authz::parse_arn(&e.arn)?.namespace != e.account
        {
            return Err(Error::Unauthorized);
        }
        contracts::validation::validate_segment_id(&e.region)?;
        let scope = Scope {
            principal: Caller::Gateway {
                account: &e.account,
                arn: &e.arn,
                userid: &e.userid,
            },
            region: &e.region,
            guards: e.guards,
        };
        let svc = &self.registry;
        let router = &svc.0.router;
        let clock = router.decision_clock.as_ref();
        scope.guards.check_deadline(clock)?;
        let db = svc.target_db(target).map_err(unknown)?;
        let header = svc.header(&db).map_err(unknown)?;
        let lease = svc.verify_lease(&scope, e.session, target, public, &header)?;

        let schema = router.get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
        if !spec.matches_existing(&schema) {
            return Err(Error::Unauthorized);
        }

        let row = read(&e.context, &db, schema.id)?;
        let current = svc.header(&db).map_err(unknown)?;
        current
            .check_snapshot(&lease, clock.now_ms())
            .map_err(|_| Error::Unauthorized)?;
        scope.guards.check_deadline(clock)?;

        if current.revision != header.revision || current.deployment != header.deployment {
            return Err(Error::conflict("stack changed during observation"));
        }
        Ok(row)
    }
}

impl ServiceOwner for Owners {
    fn observe_iam(
        &self,
        e: contracts::stack_rpc::mutation::Evaluated<contracts::stack_rpc::iam::Observe>,
    ) -> Result<Option<contracts::stack_rpc::iam::Observation<Vec<u8>>>> {
        let entity = e.context.entity()?;
        self.observe(
            e,
            |c| (&c.target, &c.lease),
            contracts::table::platform_specs::auth_policies_spec(),
            |_, _, id| entity.read(self.registry.0.router.as_ref(), id),
        )
    }

    fn observe_function(
        &self,
        e: contracts::stack_rpc::mutation::Evaluated<contracts::stack_rpc::function::Observe>,
    ) -> Result<Option<contracts::stack_rpc::function::LiveRow>> {
        use stack::registry::{Key, Row};
        e.context.validate()?;
        self.observe(
            e,
            |c| (&c.target, &c.lease),
            contracts::table::platform_specs::function_functions_spec(),
            |c, db, id| {
                let Some(row) = c.read(self.registry.0.router.as_ref(), id)? else {
                    return Ok(None);
                };
                let address = ResourceAddr::new(ResourceKind::Function, &c.logical);
                let key = Key::Inventory(address.clone()).sk(&c.target);
                let conflict = || Error::conflict("Function ownership conflict");
                let bytes = self
                    .registry
                    .settled(db, &key)
                    .map_err(unknown)?
                    .ok_or_else(conflict)?;
                match super::unpack(&bytes).map_err(unknown)? {
                    Row::Inventory(addr, item)
                        if addr == address
                            && item.id.0 == row.instance_id
                            && item.physical.0 == c.name =>
                    {
                        Ok(Some(row))
                    }
                    _ => Err(conflict()),
                }
            },
        )
    }

    fn execute(&self, request: ServiceCall) -> Result<ServiceReply> {
        let e = request.evaluation;
        let c = e.context;
        c.validate_shape()?;
        let scope = Scope {
            principal: Caller::Gateway {
                account: &e.account,
                arn: &e.arn,
                userid: &e.userid,
            },
            region: &e.region,
            guards: e.guards,
        };
        let clock = self.registry.0.router.decision_clock.as_ref();
        let is_iam_publish =
            matches!(c.kind, Kind::IamRole | Kind::IamPolicy) && c.action != Action::Recover;
        let is_table_create = c.kind == Kind::Table
            && c.action == Action::Create
            && !is_platform_table_name(&c.name)
            && matches!(
                (&scope.principal, &request.effect),
                (
                    Caller::Gateway { account, .. },
                    Effect::CreateTable { spec, .. }
                ) if spec.name == c.name
                    && spec.ownership == contracts::table::TableOwnership::user(*account)
                    && spec.validate().is_ok()
            );
        let allow_second_boundary = is_iam_publish || is_table_create;
        let pre_admit_second_boundary = match scope.guards.check_deadline(clock) {
            Ok(()) => false,
            Err(_)
                if allow_second_boundary
                    && scope
                        .guards
                        .is_sole_second_boundary_expiry(clock.now_ms(), c.lease.expires_at_ms) =>
            {
                true
            }
            Err(err) => return Err(err),
        };
        let kind = match c.kind {
            Kind::Table if !is_platform_table_name(&c.name) => ResourceKind::Table,
            Kind::Queue => ResourceKind::Queue,
            Kind::KvCluster if c.dependencies.is_empty() => ResourceKind::KvCluster,
            Kind::RdbDatabase => ResourceKind::RdbDatabase,
            Kind::RdbRole => ResourceKind::RdbRole,
            Kind::IamPolicy => ResourceKind::IamPolicy,
            Kind::IamRole => ResourceKind::IamRole,
            Kind::Function | Kind::FunctionCode => ResourceKind::Function,
            Kind::EventSourceMapping => ResourceKind::Trigger,
            Kind::AutoIndex
                if c.action != Action::Recover && !self.registry.0.router.owns_local_ddl() =>
            {
                return Err(contracts::auto_rag::auto_index_unsupported_topology());
            }
            Kind::AutoIndex => ResourceKind::AutoIndex,
            Kind::Trigger => ResourceKind::Trigger,
            Kind::Bucket => ResourceKind::Bucket,
            Kind::BucketPolicy => ResourceKind::BucketPolicy,
            _ => return Err(Error::Unauthorized),
        };
        let intent = Intent {
            target: c.target.clone(),
            address: ResourceAddr::new(kind, &c.logical),
            name: PhysicalName(c.name.clone()),
            mutation: match &c.action {
                Action::Create | Action::Recover => Mutation::Create,
                Action::Update(id) => Mutation::Update(PhysicalId(id.clone())),
                Action::Delete(id) => Mutation::Delete(PhysicalId(id.clone())),
            },
            operation_id: Digest(c.operation_id.clone()),
            digest: if matches!(c.kind, Kind::KvCluster | Kind::RdbDatabase | Kind::RdbRole) {
                super::digest(&(&e.arn, &e.userid, c.intent_digest()?)).map_err(unknown)?
            } else {
                Digest(model::hex::encode(&c.intent_digest()?))
            },
        };
        let svc = &self.registry;
        let (lease, prior) = svc.admit(&scope, e.session, &c, &intent)?;
        if pre_admit_second_boundary {
            if prior.is_none()
                && scope
                    .guards
                    .is_sole_second_boundary_expiry(clock.now_ms(), lease.expires_at_ms)
            {
                return Ok(ServiceReply::SecondBoundaryExpired);
            }
            return Err(Error::Unauthorized);
        }
        if let Err(err) = scope.guards.check_deadline(clock) {
            if allow_second_boundary
                && prior.is_none()
                && scope
                    .guards
                    .is_sole_second_boundary_expiry(clock.now_ms(), lease.expires_at_ms)
            {
                return Ok(ServiceReply::SecondBoundaryExpired);
            }
            return Err(err);
        }
        if c.kind == Kind::Trigger {
            let Effect::Notification(config) = request.effect else {
                return Err(Error::Unauthorized);
            };
            if model::ChunkId::from_bytes(&serde_json::to_vec(&config).map_err(Error::backend)?).0
                != c.payload
            {
                return Err(Error::Unauthorized);
            }
            if let Some(receipt) = prior {
                let id = receipt.incarnation.0;
                let (_, parent) = self.catalog.bound_parent(&scope, &intent, &id)?;
                c.check_bucket_binding(parent.container.bucket_instance())?;
                svc.0.router.refresh_notifications();
                return Ok(ServiceReply::Published(id));
            }
            let owner = svc
                .bucket_owner(&self.catalog)
                .notification_plan(&scope, &intent, &c, *config)?;
            let id = svc.attempt(&scope, &lease, owner.descriptor()?, &owner)?;
            return Ok(ServiceReply::Published(id.0));
        }
        if c.kind == Kind::AutoIndex {
            return self.auto_index(&scope, &lease, &c, &intent, request.effect, prior);
        }
        if matches!(c.kind, Kind::Bucket | Kind::BucketPolicy) {
            return self.bucket(&scope, &lease, &c, &intent, request.effect, prior);
        }
        let prior = prior.map(|r| r.incarnation);
        if matches!(c.kind, Kind::RdbDatabase | Kind::RdbRole) {
            use rdb::catalog::publication::{Outcome, Publication};
            let admin = match &request.effect {
                Effect::RdbChallenge { admin } => admin,
                Effect::Rdb(input) => &input.admin,
                _ => return Err(Error::Unauthorized),
            };
            let publication = Publication {
                port: svc.0.router.as_ref(),
                context: &c,
                region: scope.region,
                cluster: c.dependencies.get("cluster").ok_or(Error::Unauthorized)?,
                admin,
            };
            let Effect::Rdb(input) = &request.effect else {
                return publication.challenge();
            };
            let owner_digest = model::ChunkId::from_bytes(&input.body).0;
            let (id, actions) = match publication.plan(input, prior.map(|v| v.0))? {
                Outcome::Read(reply) => {
                    svc.replay(&scope, &lease, &intent).map_err(unknown)?;
                    scope
                        .guards
                        .check_deadline(svc.0.router.decision_clock.as_ref())?;
                    return Ok(reply);
                }
                Outcome::DropDatabase(plan) => {
                    let descriptor = stack::publication::Descriptor {
                        intent,
                        region: scope.region.into(),
                        incarnation: PhysicalId(plan.incarnation.clone()),
                        owner_digest,
                    };
                    self.rdb.drop_owned_database(
                        *plan,
                        |close, actions, effect| {
                            #[cfg(test)]
                            if let Some(hook) = &self.before_drop_step {
                                hook()?;
                            }
                            svc.database_step(
                                &scope,
                                &lease,
                                &descriptor.intent,
                                close,
                                actions,
                                effect,
                            )
                            .map_err(unknown)
                        },
                        |actions| {
                            svc.attempt(
                                &scope,
                                &lease,
                                &descriptor,
                                &super::TableParticipant(Some(actions)),
                            )?;
                            Ok(())
                        },
                    )?;
                    return Ok(ServiceReply::Published(descriptor.incarnation.0));
                }
                Outcome::Publish(id, actions) => (id, actions),
            };
            let descriptor = stack::publication::Descriptor {
                intent,
                region: scope.region.into(),
                incarnation: PhysicalId(id),
                owner_digest,
            };
            return Ok(ServiceReply::Published(
                svc.attempt(
                    &scope,
                    &lease,
                    &descriptor,
                    &super::TableParticipant(Some(actions)),
                )?
                .0,
            ));
        }
        if matches!(
            c.kind,
            Kind::IamRole
                | Kind::IamPolicy
                | Kind::Function
                | Kind::FunctionCode
                | Kind::EventSourceMapping
                | Kind::KvCluster
        ) {
            return self.platform(&scope, &lease, &c, &intent, request.effect, prior);
        }
        let revision = || c.expected_revision.ok_or(Error::Unauthorized);
        let schema = || {
            svc.0
                .router
                .get_table_schema_by_name(&TableName::parse(&c.name)?)
        };
        let changed = || Error::conflict("stack incarnation changed");
        let id = match (c.kind, c.action, request.effect) {
            (kind, Action::Recover, Effect::Recover) => {
                let Some(id) = prior else {
                    return Ok(ServiceReply::Missing);
                };
                let (revision, binding) = match kind {
                    Kind::Queue => {
                        let (_, row) = svc
                            .recorded_queue(&self.queues, &scope, &intent, Some(id.clone()))
                            .map_err(unknown)?
                            .ok_or_else(changed)?;
                        (
                            row.revision,
                            LiveBinding::Queue {
                                url: row.queue_url,
                                arn: row.queue_arn,
                            },
                        )
                    }
                    Kind::Table => {
                        let Caller::Gateway { account, .. } = scope.principal else {
                            return Err(Error::Unauthorized);
                        };
                        let live = schema()?;
                        if live.ownership != contracts::table::TableOwnership::user(account)
                            || physical_id(&live) != id
                        {
                            return Err(changed());
                        }
                        (live.schema_version, LiveBinding::Table(Box::new(live)))
                    }
                    _ => return Err(Error::Unauthorized),
                };
                scope
                    .guards
                    .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
                return Ok(ServiceReply::Recovered {
                    incarnation: id.0,
                    binding,
                    revision,
                });
            }
            (Kind::Queue, action, effect) => {
                let change = match (action, effect) {
                    (Action::Create, Effect::CreateQueue { attributes, tags }) => {
                        QueueChange::Create { attributes, tags }
                    }
                    (Action::Update(_), Effect::SetQueueAttributes(attributes)) => {
                        QueueChange::Attributes {
                            revision: revision()?,
                            attributes,
                        }
                    }
                    (Action::Delete(_), Effect::Delete) => QueueChange::Delete {
                        revision: revision()?,
                    },
                    _ => return Err(Error::Unauthorized),
                };
                svc.publish_queue_from(&self.queues, &scope, &lease, &intent, &change, prior)?
            }
            (Kind::Table, action, effect) => {
                let Caller::Gateway { account, .. } = scope.principal else {
                    return Err(Error::Unauthorized);
                };
                let expected_owner = contracts::table::TableOwnership::user(account);
                let plan = match (action, effect) {
                    (Action::Create, Effect::CreateTable { spec, partitions })
                        if spec.name == c.name && spec.ownership == expected_owner =>
                    {
                        spec.validate()?;
                        CatalogRequest::Create { spec, partitions }
                    }
                    (action, effect) => {
                        let (id, change) = match (action, effect) {
                            (Action::Update(id), Effect::Stream(update)) => {
                                (id, Change::Stream(update))
                            }
                            (Action::Delete(id), Effect::Delete) => (id, Change::Delete),
                            _ => return Err(Error::Unauthorized),
                        };
                        if let Some(prior) = prior {
                            return Ok(ServiceReply::Published(prior.0));
                        }
                        let live = schema()?;
                        if live.ownership != expected_owner || physical_id(&live).0 != id {
                            return Err(changed());
                        }
                        CatalogRequest::Existing {
                            id: live.id,
                            revision: revision()?,
                            change,
                        }
                    }
                };
                if let Some(prior) = prior {
                    return Ok(ServiceReply::Published(prior.0));
                }
                let (plan, placement) = svc.plan_table(plan)?;
                match svc.publish_table(&scope, &lease, intent, plan, placement) {
                    Ok(id) => id,
                    Err(super::PublicationFailure::SecondBoundaryExpired) if is_table_create => {
                        return Ok(ServiceReply::SecondBoundaryExpired);
                    }
                    Err(failure) => return Err(failure.into()),
                }
            }
            _ => return Err(Error::Unauthorized),
        };
        Ok(ServiceReply::Published(id.0))
    }
}

use contracts::{
    containers::{
        Container,
        ownership::{BucketOwnership, OwnerSource},
    },
    stack_rpc::{
        bucket::Projection,
        mutation::{EpochGuards, MutationContext},
    },
    table::{TableId, TransactWriteAction, platform_specs::auth_resource_policies_spec},
};

struct BucketImage<'a> {
    image: &'a Projection,
    table: TableId,
    guards: &'a EpochGuards,
}

impl BucketOwnership for BucketImage<'_> {
    fn activate(
        &self,
        _: OwnerSource,
        bucket: &Container,
        _: &str,
    ) -> Result<(String, TransactWriteAction)> {
        self.image.activate(bucket, self.table, self.guards)
    }
    fn remove(
        &self,
        _: OwnerSource,
        bucket: &Container,
        _: &str,
    ) -> Result<Vec<TransactWriteAction>> {
        self.image.retire(bucket, self.table, self.guards)
    }
}

impl Owners {
    fn auto_index(
        &self,
        scope: &Scope<'_>,
        lease: &super::Lease,
        c: &MutationContext,
        intent: &Intent,
        effect: Effect,
        prior: Option<super::Receipt>,
    ) -> Result<ServiceReply> {
        match (&c.action, &effect) {
            (Action::Recover, Effect::Recover) if prior.is_none() => {
                return Ok(ServiceReply::Missing);
            }
            (Action::Recover, Effect::Recover) => {}
            (Action::Delete(_), Effect::Delete)
                if c.payload == model::ChunkId::from_bytes(b"").0 => {}
            (Action::Create | Action::Update(_), Effect::AutoIndex(req)) => {
                req.validate()?;
                if req.bucket != c.name
                    || model::ChunkId::from_bytes(&serde_json::to_vec(req).map_err(Error::backend)?)
                        .0
                        != c.payload
                {
                    return Err(Error::Unauthorized);
                }
            }
            _ => return Err(Error::Unauthorized),
        }
        if let Some(receipt) = prior {
            let id = c.dependencies.get("bucket").ok_or(Error::Unauthorized)?;
            let (_, parent) = self.catalog.bound_parent(scope, intent, id)?;
            let instance = parent.container.bucket_instance();
            c.check_bucket_binding(instance)?;
            scope
                .guards
                .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
            // The exact intent digest includes the original revision, dependencies
            // and payload. A successful retry must not inspect a successor policy.
            if receipt.incarnation.as_str() != id {
                return Err(Error::Unauthorized);
            }
            return Ok(if c.action == Action::Recover {
                // Recover is create-only. Every newly bound configuration
                // starts at revision one, regardless of later edits.
                ServiceReply::Recovered {
                    incarnation: receipt.incarnation.0,
                    revision: 1,
                    binding: LiveBinding::Bucket {
                        generation: instance.owner_generation,
                    },
                }
            } else {
                ServiceReply::Published(receipt.incarnation.0)
            });
        }
        let request = match &effect {
            Effect::AutoIndex(req) => Some(req.as_ref()),
            Effect::Delete => None,
            _ => return Err(Error::Unauthorized),
        };
        let owner = self
            .registry
            .bucket_owner(&self.catalog)
            .index_plan(scope, intent, c, request)?;
        let id = self
            .registry
            .attempt(scope, lease, owner.descriptor()?, &owner)?;
        Ok(ServiceReply::Published(id.0))
    }

    fn bucket(
        &self,
        scope: &Scope<'_>,
        lease: &super::Lease,
        c: &MutationContext,
        intent: &Intent,
        effect: Effect,
        prior: Option<super::Receipt>,
    ) -> Result<ServiceReply> {
        let svc = &self.registry;
        let tables = &svc.0.router;
        let policy = c.kind == Kind::BucketPolicy;
        let parent = || {
            let id = c.dependencies.get("bucket").ok_or(Error::Unauthorized)?;
            if matches!(&c.action,Action::Delete(other)|Action::Update(other) if other!=id) {
                return Err(Error::Unauthorized);
            }
            self.catalog.bound_parent(scope, intent, id)
        };
        let recover = c.action == Action::Recover;
        if recover != matches!(effect, Effect::Recover) {
            return Err(Error::Unauthorized);
        }
        if let Some(receipt) = prior {
            let id = receipt.incarnation;
            if policy && c.dependencies.get("bucket") != Some(&id.0) {
                return Err(Error::Unauthorized);
            }
            if !recover {
                return Ok(ServiceReply::Published(id.0));
            }
            let (_, bound) = self.catalog.bound_parent(scope, intent, id.as_str())?;
            let bucket = bound.container;
            let revision = if policy {
                receipt.policy_revision.ok_or(Error::Unauthorized)?
            } else {
                bucket.revision
            };
            scope
                .guards
                .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
            return Ok(ServiceReply::Recovered {
                incarnation: id.0,
                revision,
                binding: LiveBinding::Bucket {
                    generation: bucket.bucket_instance().owner_generation,
                },
            });
        }
        if recover {
            return Ok(ServiceReply::Missing);
        }
        if matches!(effect, Effect::InspectBucket) {
            let bucket = if policy {
                parent()?.1.container
            } else {
                // Reject unbound deletes before revealing even the emptiness
                // of the candidate. Commit independently checks the binding.
                if let Action::Delete(id) = &c.action {
                    self.catalog.bound_parent(scope, intent, id)?;
                }
                let Some((_, bucket)) = self.catalog.candidate(intent)? else {
                    return Ok(ServiceReply::BucketNotEmpty);
                };
                bucket
            };
            return Ok(ServiceReply::Candidate(bucket));
        }
        let Effect::Bucket(image) = effect else {
            return Err(Error::Unauthorized);
        };
        let spec = auth_resource_policies_spec();
        let schema = tables.get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
        if !spec.matches_existing(&schema) {
            return Err(Error::Unauthorized);
        }
        let id = if policy {
            let parent = parent()?;
            let plan = image.plan(
                &parent.1.container,
                schema.id,
                &scope.guards,
                c.action == Action::Create,
                matches!(c.action, Action::Delete(_)),
            )?;
            self.catalog
                .commit_policy(tables.clone(), scope, lease, intent, parent, plan)
                .map_err(unknown)?
                .ok_or(Error::Unauthorized)?
        } else {
            let owner = BucketImage {
                image: &image,
                table: schema.id,
                guards: &scope.guards,
            };
            self.catalog
                .publish_bucket(tables.clone(), scope, lease, intent, &owner)
                .map_err(unknown)?
        };
        Ok(ServiceReply::Published(id.0))
    }
}

impl Owners {
    fn platform(
        &self,
        scope: &Scope<'_>,
        lease: &super::Lease,
        c: &contracts::stack_rpc::mutation::MutationContext,
        intent: &Intent,
        effect: Effect,
        prior: Option<PhysicalId>,
    ) -> Result<ServiceReply> {
        use contracts::table::{EnsurePlatformTableSpec, platform_specs::function_functions_spec};
        use contracts::{
            stack_rpc::iam::Target,
            table::{
                AttributeValue::{N, S},
                GetItemReq, TablePort,
                platform_specs::auth_policies_spec,
            },
        };
        let svc = &self.registry;
        let router = &svc.0.router;
        let resolve = |spec: EnsurePlatformTableSpec| {
            let schema = router.get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
            if !spec.matches_existing(&schema) {
                return Err(Error::Unauthorized);
            }
            Ok(schema.id)
        };
        let kv = if c.kind == Kind::KvCluster {
            let table_id = resolve(contracts::table::platform_specs::kvstore_clusters_spec())?;
            let binding = super::digest(&(scope.region, &c.target, &c.logical)).map_err(unknown)?;
            Some((table_id, binding))
        } else {
            None
        };
        let cluster = kv
            .as_ref()
            .map(|(table_id, binding)| kvstore::control::ClusterPublication {
                table: router.as_ref(),
                table_id: *table_id,
                context: c,
                scope: binding.as_str(),
            });
        let function = matches!(c.kind, Kind::Function | Kind::FunctionCode);
        let esm = c.kind == Kind::EventSourceMapping;
        if c.action == Action::Recover {
            if esm {
                let Effect::RecoverEsm(uuid) = &effect else {
                    return Err(Error::Unauthorized);
                };
                if !contracts::stack_rpc::function::valid_esm_uuid(uuid) {
                    return Err(Error::Unauthorized);
                }
                let Some(id) = prior else {
                    return Ok(ServiceReply::Missing);
                };
                if id.0 != *uuid {
                    return Err(Error::conflict("stack incarnation changed"));
                }
                let source_arn = c.dependencies.get("sourceArn").ok_or(Error::Unauthorized)?;
                let table_id = resolve(
                    contracts::table::platform_specs::function_event_source_mappings_spec(),
                )?;
                let row = router
                    .get_item(&GetItemReq {
                        table_id,
                        key: contracts::stack_rpc::function::key(&c.target.account, uuid),
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: Default::default(),
                    })?
                    .item
                    .ok_or_else(|| Error::conflict("stack entity removed"))?;
                let Some(S(raw)) =
                    row.get(contracts::table::platform_specs::FUNCTION_ROW_PAYLOAD_ATTR)
                else {
                    return Err(Error::Unauthorized);
                };
                let payload: serde_json::Value =
                    serde_json::from_str(raw).map_err(|_| Error::Unauthorized)?;
                let expected_fn_arn =
                    contracts::authz::Arn::function(scope.region, &c.target.account, &c.name, None)
                        .to_gamja_arn();
                if payload["uuid"] != *uuid
                    || payload["namespace"] != c.target.account
                    || payload["function_name"] != c.name
                    || !payload["qualifier"].is_null()
                    || payload["event_source_arn"] != *source_arn
                    || payload["function_arn"] != expected_fn_arn
                {
                    return Err(Error::conflict("stack incarnation changed"));
                }
                svc.replay(scope, lease, intent)
                    .map_err(unknown)?
                    .ok_or(Error::Unauthorized)?;
                scope
                    .guards
                    .check_deadline(router.decision_clock.as_ref())?;
                return Ok(ServiceReply::Recovered {
                    incarnation: id.0,
                    revision: 1,
                    binding: LiveBinding::EventSourceMapping {
                        source_arn: source_arn.clone(),
                        function_arn: expected_fn_arn,
                    },
                });
            }
            if !matches!(effect, Effect::Recover) {
                return Err(Error::Unauthorized);
            }
            let Some(id) = prior else {
                return Ok(ServiceReply::Missing);
            };
            if let Some(cluster) = cluster {
                let revision = cluster.recover(&id.0)?;
                svc.replay(scope, lease, intent)
                    .map_err(unknown)?
                    .ok_or(Error::Unauthorized)?;
                scope
                    .guards
                    .check_deadline(router.decision_clock.as_ref())?;
                return Ok(ServiceReply::Recovered {
                    incarnation: id.0,
                    revision,
                    binding: LiveBinding::KvCluster {
                        arn: contracts::authz::Arn::kvstore_cluster(
                            scope.region,
                            &c.target.account,
                            &c.name,
                        )
                        .to_gamja_arn(),
                    },
                });
            }
            let (table_id, key, attr) = if function {
                (
                    resolve(function_functions_spec())?,
                    contracts::stack_rpc::function::key(&c.target.account, &c.name),
                    "instance_id",
                )
            } else {
                (
                    resolve(auth_policies_spec())?,
                    Target::new(c)?.key(),
                    "stack_owner",
                )
            };
            let row = router
                .get_item(&GetItemReq {
                    table_id,
                    key,
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item
                .ok_or_else(|| Error::conflict("stack entity removed"))?;
            if row.get(attr) != Some(&S(id.0.clone())) {
                return Err(Error::conflict("stack incarnation changed"));
            }
            svc.replay(scope, lease, intent)
                .map_err(unknown)?
                .ok_or(Error::Unauthorized)?;
            scope
                .guards
                .check_deadline(router.decision_clock.as_ref())?;
            if function {
                let Some(S(revision_id)) = row.get("revision_id") else {
                    return Err(Error::Unauthorized);
                };
                let arn =
                    contracts::authz::Arn::function(scope.region, &c.target.account, &c.name, None)
                        .to_gamja_arn();
                use contracts::stack_rpc::function::CodeBinding;
                let code_sha256 = match c.function_code()? {
                    CodeBinding::Pinned(digest) => Some(digest.to_owned()),
                    CodeBinding::InlineOrAbsent => None,
                    CodeBinding::Inspect => return Err(Error::Unauthorized),
                };
                return Ok(ServiceReply::RecoveredFunction {
                    code_sha256,
                    incarnation: id.0,
                    arn,
                    revision_id: revision_id.clone(),
                });
            }
            let Some(N(epoch)) = row.get("epoch") else {
                return Err(Error::Unauthorized);
            };
            return Ok(ServiceReply::Recovered {
                incarnation: id.0,
                revision: epoch.parse().map_err(|_| Error::Unauthorized)?,
                binding: LiveBinding::Iam {
                    arn: Target::new(c)?.arn,
                },
            });
        }
        if matches!(effect, Effect::InspectReceipt) {
            return Ok(prior.map_or(ServiceReply::Missing, |id| ServiceReply::Published(id.0)));
        }
        let (id, actions) = match &effect {
            Effect::KvCluster(body) if cluster.is_some() => {
                if model::ChunkId::from_bytes(body).0 != c.payload {
                    return Err(Error::Unauthorized);
                }
                if let Some(id) = prior {
                    return Ok(ServiceReply::Published(id.0));
                }
                let (id, action) = cluster.ok_or(Error::Unauthorized)?.plan(body)?;
                (id, vec![action])
            }
            Effect::Iam(image) if !function && !esm && cluster.is_none() => {
                image.publication(c, &scope.guards, resolve(auth_policies_spec())?)?
            }
            Effect::Function(image) if function => {
                (image.instance.clone(), image.publication(c, resolve)?)
            }
            Effect::EventSourceMapping(image) if esm => (
                image.uuid.clone(),
                image.publication(c, scope.region, resolve)?,
            ),
            _ => return Err(Error::Unauthorized),
        };
        let is_iam = matches!(&effect, Effect::Iam(_));
        let descriptor = stack::publication::Descriptor {
            intent: intent.clone(),
            region: scope.region.to_owned(),
            incarnation: PhysicalId(id),
            owner_digest: model::ChunkId::from_bytes(&contracts::stack_rpc::encode(&effect)?).0,
        };
        match svc.attempt(
            scope,
            lease,
            &descriptor,
            &super::TableParticipant(Some(actions)),
        ) {
            Ok(result) => Ok(ServiceReply::Published(result.0)),
            Err(super::PublicationFailure::SecondBoundaryExpired) if is_iam => {
                Ok(ServiceReply::SecondBoundaryExpired)
            }
            Err(failure) => Err(failure.into()),
        }
    }
}
