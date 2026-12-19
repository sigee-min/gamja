//! Only service mTLS routes reach this adapter. The agent owns every plan.
#[path = "transition.rs"]
mod transition;

use super::Publications;
use crate::catalog::Catalog;
use contracts::{
    authz::Arn,
    containers::{
        Container,
        ownership::{BucketOwnership, OwnerSource},
    },
    stack_rpc::{
        bucket::Projection,
        function::{self as fn_rpc, CodeBinding},
        iam::Target,
        mutation::{
            Action, Effect, EpochGuards, Evaluated, Kind, LiveBinding, MutationContext,
            ServiceCall, ServiceOwner, ServiceReply,
        },
    },
    table::{
        AttributeValue::{N, S},
        EnsurePlatformTableSpec, GetItemReq, Item, TableId, TableKey, TableName, TableOwnership,
        TablePort, TableSchema, TransactWriteAction,
        ddl_publication::Change,
        is_platform_table_name,
        platform_specs::{
            FUNCTION_ROW_PAYLOAD_ATTR, auth_policies_spec, auth_resource_policies_spec,
            function_event_source_mappings_spec, function_functions_spec, kvstore_clusters_spec,
        },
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
        session: contracts::stack_rpc::publication::SigningSession,
        c: &MutationContext,
        intent: &Intent,
    ) -> Result<(super::Lease, Option<super::Receipt>)> {
        let db = self.db(scope, intent).map_err(unknown)?;
        let header = self.header(&db).map_err(unknown)?;
        // Apply can prune. Destroy can recover and retire but cannot create or update.
        if (c.action != Action::Recover && header.require_apply().is_err())
            || (header.destroy && matches!(c.action, Action::Create | Action::Update(_)))
        {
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

fn scope_of<'a>(
    account: &'a str,
    arn: &'a str,
    userid: &'a str,
    region: &'a str,
    guards: EpochGuards,
) -> Scope<'a> {
    Scope {
        principal: Caller::Gateway {
            account,
            arn,
            userid,
        },
        region,
        guards,
    }
}

fn json_payload_digest<T: serde::Serialize>(val: &T) -> Result<[u8; 32]> {
    Ok(ChunkId::from_bytes(&serde_json::to_vec(val).map_err(Error::backend)?).0)
}

impl Owners {
    fn resolve_platform_table(&self, spec: EnsurePlatformTableSpec) -> Result<TableId> {
        let schema = self
            .registry
            .0
            .router
            .get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
        if !spec.matches_existing(&schema) {
            return Err(Error::Unauthorized);
        }
        Ok(schema.id)
    }

    fn attempt_table(
        &self,
        scope: &Scope<'_>,
        lease: &super::Lease,
        descriptor: &Descriptor,
        actions: Vec<TransactWriteAction>,
    ) -> super::Attempt<PhysicalId> {
        self.registry.attempt(
            scope,
            lease,
            descriptor,
            &super::TableParticipant(Some(actions)),
        )
    }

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

    fn get_consistent_item(&self, table_id: TableId, key: TableKey) -> Result<Item> {
        self.registry
            .0
            .router
            .get_item(&GetItemReq {
                table_id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
            .ok_or_else(|| Error::conflict("stack entity removed"))
    }

    fn observe<C, T>(
        &self,
        e: Evaluated<C>,
        inputs: impl FnOnce(&C) -> (&super::StackTarget, &super::Lease),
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
        let scope = scope_of(&e.account, &e.arn, &e.userid, &e.region, e.guards);
        let svc = &self.registry;
        let clock = svc.0.router.decision_clock.as_ref();
        scope.guards.check_deadline(clock)?;
        let db = svc.target_db(target).map_err(unknown)?;
        let header = svc.header(&db).map_err(unknown)?;
        let lease = svc.verify_lease(&scope, e.session, target, public, &header)?;
        let table_id = self.resolve_platform_table(spec)?;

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
        let scope = scope_of(&e.account, &e.arn, &e.userid, &e.region, e.guards);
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
        let (lease, prior) = svc.admit(&scope, e.session, c, &intent)?;
        let sb_expired = prior.is_none() && is_sole_sb_expiry(lease.expires_at_ms);
        if pre_admit_sb {
            return if sb_expired {
                Ok(ServiceReply::SecondBoundaryExpired)
            } else {
                Err(Error::Unauthorized)
            };
        }
        if let Err(err) = scope.guards.check_deadline(clock) {
            return if allow_sb && sb_expired {
                Ok(ServiceReply::SecondBoundaryExpired)
            } else {
                Err(err)
            };
        }
        if c.kind == Kind::Trigger {
            let Effect::Notification(config) = request.effect else {
                return Err(Error::Unauthorized);
            };
            if json_payload_digest(&config)? != c.payload {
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
            let make_desc = |intent, incarnation| Descriptor {
                intent,
                region: scope.region.into(),
                incarnation: PhysicalId(incarnation),
                owner_digest,
            };
            let (id, actions) = match publication.plan(input, prior.map(|r| r.incarnation.0))? {
                Outcome::Read(reply) => {
                    svc.replay(&scope, &lease, &intent).map_err(unknown)?;
                    scope.guards.check_deadline(clock)?;
                    return Ok(reply);
                }
                Outcome::DropDatabase(plan) => {
                    let descriptor = make_desc(intent, plan.incarnation.clone());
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
                        |actions| {
                            self.attempt_table(&scope, &lease, &descriptor, actions)?;
                            Ok(())
                        },
                    )?;
                    return Ok(ServiceReply::Published(descriptor.incarnation.0));
                }
                Outcome::Publish(id, actions) => (id, actions),
            };
            let descriptor = make_desc(intent, id);
            return Ok(ServiceReply::Published(
                self.attempt_table(&scope, &lease, &descriptor, actions)?.0,
            ));
        }
        if let Some(reply) = transition::prior_outcome(c, &request.effect, prior.as_ref())? {
            return Ok(reply);
        }
        if c.kind == Kind::AutoIndex {
            return self.auto_index(&scope, &lease, c, &intent, request.effect, prior);
        }
        if matches!(c.kind, Kind::Bucket | Kind::BucketPolicy) {
            return self.bucket(&scope, &lease, c, &intent, request.effect, prior);
        }
        let prior = prior.map(|r| r.incarnation);
        if transition::is_platform_kind(c.kind) {
            return self.platform(&scope, &lease, c, &intent, request.effect, prior, allow_sb);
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
        let request = match (&c.action, &effect) {
            (Action::Recover, Effect::Recover) => None,
            (Action::Delete(_), Effect::Delete) if c.payload == ChunkId::from_bytes(b"").0 => None,
            (Action::Create | Action::Update(_), Effect::AutoIndex(req)) => {
                req.validate()?;
                if req.bucket != c.name || json_payload_digest(req)? != c.payload {
                    return Err(Error::Unauthorized);
                }
                Some(req.as_ref())
            }
            _ => return Err(Error::Unauthorized),
        };
        if let Some(receipt) = prior {
            let id = c.dependencies.get("bucket").ok_or(Error::Unauthorized)?;
            let (_, parent) = self.catalog.bound_parent(scope, intent, id)?;
            let instance = parent.container.bucket_instance();
            c.check_bucket_binding(instance)?;
            scope
                .guards
                .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
            if receipt.incarnation.as_str() != id {
                return Err(Error::Unauthorized);
            }
            return Ok(if c.action == Action::Recover {
                // Recover is create-only: newly bound configurations start at revision 1.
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
        let owner = self
            .registry
            .bucket_owner(&self.catalog)
            .index_plan(scope, intent, c, request)?;
        Ok(ServiceReply::Published(
            self.registry
                .attempt(scope, lease, owner.descriptor()?, &owner)?
                .0,
        ))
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
        let tables = &self.registry.0.router;
        let policy = c.kind == Kind::BucketPolicy;
        let parent = || {
            let id = c.dependencies.get("bucket").ok_or(Error::Unauthorized)?;
            if matches!(&c.action, Action::Delete(o) | Action::Update(o) if o != id) {
                return Err(Error::Unauthorized);
            }
            self.catalog.bound_parent(scope, intent, id)
        };
        if let Some(receipt) = prior {
            let id = receipt.incarnation;
            let (_, bound) = self.catalog.bound_parent(scope, intent, id.as_str())?;
            let bucket = bound.container;
            let revision = if policy {
                receipt.policy_revision.ok_or(Error::Unauthorized)?
            } else {
                bucket.revision
            };
            scope
                .guards
                .check_deadline(tables.decision_clock.as_ref())?;
            return Ok(ServiceReply::Recovered {
                incarnation: id.0,
                revision,
                binding: LiveBinding::Bucket {
                    generation: bucket.bucket_instance().owner_generation,
                },
            });
        }
        if matches!(effect, Effect::InspectBucket) {
            let bucket = if policy {
                parent()?.1.container
            } else {
                // Reject unbound deletes before revealing candidate emptiness.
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
        let table_id = self.resolve_platform_table(auth_resource_policies_spec())?;
        let id = if policy {
            let parent = parent()?;
            let plan = image.plan(
                &parent.1.container,
                table_id,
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
                table: table_id,
                guards: &scope.guards,
            };
            self.catalog
                .publish_bucket(tables.clone(), scope, lease, intent, &owner)
                .map_err(unknown)?
        };
        Ok(ServiceReply::Published(id.0))
    }

    fn platform(
        &self,
        scope: &Scope<'_>,
        lease: &super::Lease,
        c: &MutationContext,
        intent: &Intent,
        effect: Effect,
        prior: Option<PhysicalId>,
        allow_sb: bool,
    ) -> Result<ServiceReply> {
        let svc = &self.registry;
        let router = &svc.0.router;
        let resolve = |spec: EnsurePlatformTableSpec| self.resolve_platform_table(spec);
        let kv = if c.kind == Kind::KvCluster {
            let table_id = resolve(kvstore_clusters_spec())?;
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
            let id = prior.ok_or(Error::Unauthorized)?;
            let reply = if esm {
                let Effect::RecoverEsm(uuid) = &effect else {
                    return Err(Error::Unauthorized);
                };
                let source_arn = c.dependencies.get("sourceArn").ok_or(Error::Unauthorized)?;
                let table_id = resolve(function_event_source_mappings_spec())?;
                let row =
                    self.get_consistent_item(table_id, fn_rpc::key(&c.target.account, uuid))?;
                let Some(S(raw)) = row.get(FUNCTION_ROW_PAYLOAD_ATTR) else {
                    return Err(Error::Unauthorized);
                };
                let p: serde_json::Value =
                    serde_json::from_str(raw).map_err(|_| Error::Unauthorized)?;
                let fn_arn =
                    Arn::function(scope.region, &c.target.account, &c.name, None).to_gamja_arn();
                if p["uuid"] != *uuid
                    || p["namespace"] != c.target.account
                    || p["function_name"] != c.name
                    || !p["qualifier"].is_null()
                    || p["event_source_arn"] != *source_arn
                    || p["function_arn"] != fn_arn
                {
                    return Err(changed());
                }
                ServiceReply::Recovered {
                    incarnation: id.0,
                    revision: 1,
                    binding: LiveBinding::EventSourceMapping {
                        source_arn: source_arn.clone(),
                        function_arn: fn_arn,
                    },
                }
            } else if let Some(cluster) = cluster {
                let revision = cluster.recover(&id.0)?;
                ServiceReply::Recovered {
                    incarnation: id.0,
                    revision,
                    binding: LiveBinding::KvCluster {
                        arn: Arn::kvstore_cluster(scope.region, &c.target.account, &c.name)
                            .to_gamja_arn(),
                    },
                }
            } else {
                let (table_id, key, attr) = if function {
                    (
                        resolve(function_functions_spec())?,
                        fn_rpc::key(&c.target.account, &c.name),
                        "instance_id",
                    )
                } else {
                    (
                        resolve(auth_policies_spec())?,
                        Target::new(c)?.key(),
                        "stack_owner",
                    )
                };
                let row = self.get_consistent_item(table_id, key)?;
                if row.get(attr) != Some(&S(id.0.clone())) {
                    return Err(changed());
                }
                if function {
                    let Some(S(revision_id)) = row.get("revision_id") else {
                        return Err(Error::Unauthorized);
                    };
                    let code_sha256 = match c.function_code()? {
                        CodeBinding::Pinned(digest) => Some(digest.to_owned()),
                        CodeBinding::InlineOrAbsent => None,
                        CodeBinding::Inspect => return Err(Error::Unauthorized),
                    };
                    ServiceReply::RecoveredFunction {
                        code_sha256,
                        incarnation: id.0,
                        arn: Arn::function(scope.region, &c.target.account, &c.name, None)
                            .to_gamja_arn(),
                        revision_id: revision_id.clone(),
                    }
                } else {
                    let Some(N(epoch)) = row.get("epoch") else {
                        return Err(Error::Unauthorized);
                    };
                    ServiceReply::Recovered {
                        incarnation: id.0,
                        revision: epoch.parse().map_err(|_| Error::Unauthorized)?,
                        binding: LiveBinding::Iam {
                            arn: Target::new(c)?.arn,
                        },
                    }
                }
            };
            svc.replay(scope, lease, intent)
                .map_err(unknown)?
                .ok_or(Error::Unauthorized)?;
            scope
                .guards
                .check_deadline(router.decision_clock.as_ref())?;
            return Ok(reply);
        }
        let (id, actions) = match &effect {
            Effect::KvCluster(body) if cluster.is_some() => {
                if ChunkId::from_bytes(body).0 != c.payload {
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
        let descriptor = Descriptor {
            intent: intent.clone(),
            region: scope.region.to_owned(),
            incarnation: PhysicalId(id),
            owner_digest: ChunkId::from_bytes(&contracts::stack_rpc::encode(&effect)?).0,
        };
        transition::publish_reply(
            self.attempt_table(scope, lease, &descriptor, actions),
            allow_sb,
        )
    }
}
