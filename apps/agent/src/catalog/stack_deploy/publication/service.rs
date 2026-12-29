//! Only service mTLS routes reach this adapter. The agent owns every plan.
mod bucket;
mod platform;
#[path = "transition.rs"]
mod transition;

use super::{Lease, Publications, Receipt};
use crate::catalog::Catalog;
use contracts::{
    stack_rpc::{
        function as fn_rpc,
        mutation::{
            Action, Effect, Evaluated, Kind, LiveBinding, MutationContext, ServiceCall,
            ServiceOwner, ServiceReply,
        },
        publication::{Publication, SigningSession},
    },
    table::{
        EnsurePlatformTableSpec, TableId, TableName, TableOwnership, TableSchema,
        TransactWriteAction,
        ddl_publication::Change,
        is_platform_table_name,
        platform_specs::{auth_policies_spec, function_functions_spec},
    },
};
use model::{ChunkId, Error, Result};
use sqs::{SqsEngine, catalog::QueueChange};
use stack::{
    engine::{Digest, PhysicalId, PhysicalName, ResourceAddr, ResourceKind},
    publication::{
        Caller, Descriptor, Intent, Mutation, Scope,
        table::{CatalogRequest, physical_id},
    },
};
use std::sync::Arc;
use transition::{changed, unknown};

pub struct Owners {
    pub registry: Publications,
    pub rdb: Arc<rdb::RdbEngine>,
    pub queues: Arc<SqsEngine>,
    pub catalog: Arc<Catalog>,
}

impl Publications {
    /// Pin the private incarnation that authenticated this exact envelope.
    /// Keep it out of the signed request and every durable owner descriptor.
    pub(in crate::catalog::stack_deploy) fn admit(
        &self,
        scope: &Scope<'_>,
        session: SigningSession,
        c: &MutationContext,
        intent: &Intent,
    ) -> Result<(Lease, Option<Receipt>)> {
        let db = self.db(scope, intent).map_err(unknown)?;
        let header = self.header(&db).map_err(unknown)?;
        // Apply can prune. Destroy can recover and retire but cannot create or update.
        if (c.action != Action::Recover && header.require_apply().is_err())
            || (header.destroy && matches!(c.action, Action::Create | Action::Update(_)))
            || (matches!(c.action, Action::DisableRetain(_)) && !header.destroy)
            || (header.destroy
                && c.kind == Kind::AutoIndex
                && matches!(c.action, Action::Delete(_)))
        {
            return Err(Error::Unauthorized);
        }
        let lease = self.verify_lease(scope, session, &intent.target, &c.lease, &header)?;
        if c.retains_index() {
            bucket::verify_retirement(&db, c, intent, header.destroy)?;
        }
        let prior = self
            .replay_at(scope, &lease, intent, &db, &header)
            .map_err(unknown)?;
        Ok((lease, prior))
    }

    fn verify_lease(
        &self,
        scope: &Scope<'_>,
        session: SigningSession,
        target: &super::StackTarget,
        public: &Lease,
        header: &super::Header,
    ) -> Result<Lease> {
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
        Publication {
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

pub(super) struct Call<'a> {
    pub(super) registry: &'a Publications,
    pub(super) scope: &'a Scope<'a>,
    pub(super) lease: &'a Lease,
    pub(super) ctx: &'a MutationContext,
    pub(super) intent: &'a Intent,
}

impl Call<'_> {
    pub(super) fn resolve_table(
        r: &Publications,
        spec: EnsurePlatformTableSpec,
    ) -> Result<TableId> {
        let schema =
            r.0.router
                .get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
        spec.matches_existing(&schema)
            .then_some(schema.id)
            .ok_or(Error::Unauthorized)
    }

    pub(super) fn check_deadline(&self) -> Result<()> {
        self.scope
            .guards
            .check_deadline(self.registry.0.router.decision_clock.as_ref())
    }

    pub(super) fn descriptor(&self, incarnation: String, owner_digest: [u8; 32]) -> Descriptor {
        Descriptor {
            intent: self.intent.clone(),
            region: self.scope.region.to_owned(),
            incarnation: PhysicalId(incarnation),
            owner_digest,
        }
    }

    pub(super) fn attempt_table(
        &self,
        descriptor: &Descriptor,
        actions: Vec<TransactWriteAction>,
    ) -> super::Attempt<PhysicalId> {
        self.registry.attempt(
            self.scope,
            self.lease,
            descriptor,
            &super::TableParticipant(Some(actions)),
        )
    }
}

pub(super) fn json_digest(val: &impl serde::Serialize) -> Result<[u8; 32]> {
    Ok(ChunkId::from_bytes(&serde_json::to_vec(val).map_err(Error::backend)?).0)
}

impl Owners {
    fn live_user_table(&self, name: &str, account: &str, expected_id: &str) -> Result<TableSchema> {
        let live = self
            .registry
            .0
            .router
            .get_table_schema_by_name(&TableName::parse(name)?)?;
        if live.ownership != TableOwnership::user(account) || physical_id(&live).0 != expected_id {
            return Err(changed());
        }
        Ok(live)
    }

    fn observe<C, T>(
        &self,
        e: Evaluated<C>,
        inputs: impl FnOnce(&C) -> (&super::StackTarget, &Lease),
        spec: EnsurePlatformTableSpec,
        read: impl FnOnce(&C, &super::Db<'_>, TableId) -> Result<T>,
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
        let clock = svc.0.router.decision_clock.as_ref();
        scope.guards.check_deadline(clock)?;
        let db = svc.target_db(target).map_err(unknown)?;
        let header = svc.header(&db).map_err(unknown)?;
        let lease = svc.verify_lease(&scope, e.session, target, public, &header)?;
        let table_id = Call::resolve_table(svc, spec)?;

        let row = read(&e.context, &db, table_id)?;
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
        e: Evaluated<contracts::stack_rpc::iam::Observe>,
    ) -> Result<Option<contracts::stack_rpc::iam::Observation<Vec<u8>>>> {
        let entity = e.context.entity()?;
        self.observe(
            e,
            |c| (&c.target, &c.lease),
            auth_policies_spec(),
            |_, _, id| entity.read(self.registry.0.router.as_ref(), id),
        )
    }

    fn observe_function(&self, e: Evaluated<fn_rpc::Observe>) -> Result<Option<fn_rpc::LiveRow>> {
        use stack::registry::{Key, Row};
        e.context.validate()?;
        self.observe(
            e,
            |c| (&c.target, &c.lease),
            function_functions_spec(),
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
        let scope = Scope {
            principal: Caller::Gateway {
                account: &e.account,
                arn: &e.arn,
                userid: &e.userid,
            },
            region: &e.region,
            guards: e.guards,
        };
        let c = &e.context;
        c.validate_shape()?;
        let svc = &self.registry;
        let clock = svc.0.router.decision_clock.as_ref();
        let allow_sb = (matches!(c.kind, Kind::IamRole | Kind::IamPolicy)
            && c.action != Action::Recover)
            || (c.kind == Kind::Table
                && c.action == Action::Create
                && !is_platform_table_name(&c.name)
                && matches!(
                    &request.effect,
                    Effect::CreateTable { spec, .. }
                        if spec.name == c.name
                            && spec.ownership == TableOwnership::user(&e.account)
                            && spec.validate().is_ok()
                ));
        let is_sole_sb_expiry = |expires_at_ms| {
            scope
                .guards
                .is_sole_second_boundary_expiry(clock.now_ms(), expires_at_ms)
        };
        let pre_admit_sb = match scope.guards.check_deadline(clock) {
            Ok(()) => false,
            Err(_) if allow_sb && is_sole_sb_expiry(c.lease.expires_at_ms) => true,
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
            Kind::AutoIndex if c.action != Action::Recover && !svc.0.router.owns_local_ddl() => {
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
                Action::Update(id) | Action::DisableRetain(id) => {
                    Mutation::Update(PhysicalId(id.clone()))
                }
                Action::Delete(id) => Mutation::Delete(PhysicalId(id.clone())),
            },
            operation_id: Digest(c.operation_id.clone()),
            digest: if matches!(c.kind, Kind::KvCluster | Kind::RdbDatabase | Kind::RdbRole) {
                super::digest(&(&e.arn, &e.userid, c.intent_digest()?)).map_err(unknown)?
            } else {
                Digest(model::hex::encode(&c.intent_digest()?))
            },
        };
        let (lease, prior) = svc.admit(&scope, e.session, c, &intent)?;
        let sb_expired = prior.is_none() && is_sole_sb_expiry(lease.expires_at_ms);
        let deadline = if pre_admit_sb {
            Err(Error::Unauthorized)
        } else {
            scope.guards.check_deadline(clock)
        };
        if let Err(err) = deadline {
            return if allow_sb && sb_expired {
                Ok(ServiceReply::SecondBoundaryExpired)
            } else {
                Err(err)
            };
        }
        let call = Call {
            registry: svc,
            scope: &scope,
            lease: &lease,
            ctx: c,
            intent: &intent,
        };
        if c.kind == Kind::Trigger {
            let Effect::Notification(config) = request.effect else {
                return Err(Error::Unauthorized);
            };
            if json_digest(&config)? != c.payload {
                return Err(Error::Unauthorized);
            }
            if let Some(receipt) = prior {
                let id = receipt.incarnation.0;
                let (_, parent) = self.catalog.bound_parent(&scope, &intent, &id)?;
                c.check_bucket_binding(parent.container.bucket_instance()?)?;
                svc.0.router.refresh_notifications();
                return Ok(ServiceReply::Published(id));
            }
            let owner = svc
                .bucket_owner(&self.catalog)
                .notification_plan(&scope, &intent, c, *config)?;
            return Ok(ServiceReply::Published(
                svc.attempt(&scope, &lease, owner.descriptor()?, &owner)?.0,
            ));
        }
        if matches!(c.kind, Kind::RdbDatabase | Kind::RdbRole) {
            use rdb::catalog::publication::{Outcome, Publication};
            let admin = match &request.effect {
                Effect::RdbChallenge { admin } => admin,
                Effect::Rdb(input) => &input.admin,
                _ => return Err(Error::Unauthorized),
            };
            let publication = Publication {
                port: svc.0.router.as_ref(),
                context: c,
                region: scope.region,
                cluster: c.dependencies.get("cluster").ok_or(Error::Unauthorized)?,
                admin,
            };
            let Effect::Rdb(input) = &request.effect else {
                return publication.challenge();
            };
            let owner_digest = ChunkId::from_bytes(&input.body).0;
            let (id, actions) = match publication.plan(input, prior.map(|r| r.incarnation.0))? {
                Outcome::Read(reply) => {
                    svc.replay(&scope, &lease, &intent).map_err(unknown)?;
                    call.check_deadline()?;
                    return Ok(reply);
                }
                Outcome::DropDatabase(plan) => {
                    let descriptor = call.descriptor(plan.incarnation.clone(), owner_digest);
                    self.rdb.drop_owned_database(
                        *plan,
                        |close, actions, effect| {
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
                        |actions| Ok(call.attempt_table(&descriptor, actions).map(|_| ())?),
                    )?;
                    return Ok(ServiceReply::Published(descriptor.incarnation.0));
                }
                Outcome::Publish(id, actions) => (id, actions),
            };
            let descriptor = call.descriptor(id, owner_digest);
            return Ok(ServiceReply::Published(
                call.attempt_table(&descriptor, actions)?.0,
            ));
        }
        if let Some(reply) = transition::prior_outcome(c, &request.effect, prior.as_ref())? {
            return Ok(reply);
        }
        if matches!(c.kind, Kind::AutoIndex | Kind::Bucket | Kind::BucketPolicy) {
            return bucket::execute(&call, &self.catalog, request.effect, prior);
        }
        let prior = prior.map(|r| r.incarnation);
        if transition::is_platform_kind(c.kind) {
            return platform::execute(&call, request.effect, prior, allow_sb);
        }
        if c.action == Action::Recover {
            let id = prior.ok_or(Error::Unauthorized)?;
            let (revision, binding) = match c.kind {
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
                    let live = self.live_user_table(&c.name, &e.account, &id.0)?;
                    (live.schema_version, LiveBinding::Table(Box::new(live)))
                }
                _ => return Err(Error::Unauthorized),
            };
            scope.guards.check_deadline(clock)?;
            return Ok(ServiceReply::Recovered {
                incarnation: id.0,
                binding,
                revision,
            });
        }
        let rev = || c.expected_revision.ok_or(Error::Unauthorized);
        match (c.kind, request.effect) {
            (Kind::Queue, effect) => {
                let change = match (&c.action, effect) {
                    (Action::Create, Effect::CreateQueue { attributes, tags }) => {
                        QueueChange::Create { attributes, tags }
                    }
                    (Action::Update(_), Effect::SetQueueAttributes(attributes)) => {
                        QueueChange::Attributes {
                            revision: rev()?,
                            attributes,
                        }
                    }
                    (Action::Delete(_), Effect::Delete) => QueueChange::Delete { revision: rev()? },
                    _ => return Err(Error::Unauthorized),
                };
                Ok(ServiceReply::Published(
                    svc.publish_queue_from(&self.queues, &scope, &lease, &intent, &change, prior)?
                        .0,
                ))
            }
            (Kind::Table, effect) => {
                let plan = match (&c.action, effect) {
                    (Action::Create, Effect::CreateTable { spec, partitions })
                        if spec.name == c.name
                            && spec.ownership == TableOwnership::user(&e.account) =>
                    {
                        spec.validate()?;
                        if let Some(id) = prior {
                            return Ok(ServiceReply::Published(id.0));
                        }
                        CatalogRequest::Create { spec, partitions }
                    }
                    (action, effect) => {
                        let (id, change) = match (action, effect) {
                            (Action::Update(id), Effect::Stream(u)) => (id, Change::Stream(u)),
                            (Action::Delete(id), Effect::Delete) => (id, Change::Delete),
                            _ => return Err(Error::Unauthorized),
                        };
                        CatalogRequest::Existing {
                            id: self.live_user_table(&c.name, &e.account, id)?.id,
                            revision: rev()?,
                            change,
                        }
                    }
                };
                let (plan, placement) = svc.plan_table(plan)?;
                transition::publish_reply(
                    svc.publish_table(&scope, &lease, intent, plan, placement),
                    allow_sb,
                )
            }
            _ => Err(Error::Unauthorized),
        }
    }
}
