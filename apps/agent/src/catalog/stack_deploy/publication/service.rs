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
    pub queues: Arc<SqsEngine>,
    pub catalog: Arc<Catalog>,
}

fn unknown(_: StateError) -> Error {
    Error::outcome_unknown("stack publication was not confirmed")
}

impl From<super::PublicationFailure> for Error {
    fn from(failure: super::PublicationFailure) -> Self {
        match failure {
            // Same public denial as the authorization deadline recheck.
            super::PublicationFailure::Expired => Error::Unauthorized,
            super::PublicationFailure::Unconfirmed(error) => unknown(error),
        }
    }
}

impl ServiceOwner for Owners {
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
        scope
            .guards
            .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
        let kind = match c.kind {
            Kind::Table if !is_platform_table_name(&c.name) => ResourceKind::Table,
            Kind::Queue => ResourceKind::Queue,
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
            digest: Digest(model::hex::encode(&c.intent_digest()?)),
        };
        let svc = &self.registry;
        let prior = svc.replay(&scope, &c.lease, &intent).map_err(unknown)?;
        scope
            .guards
            .check_deadline(self.registry.0.router.decision_clock.as_ref())?;
        if matches!(c.kind, Kind::Bucket | Kind::BucketPolicy) {
            return self.bucket(&scope, &c, &intent, request.effect, prior);
        }
        let prior = prior.map(|r| r.incarnation);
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
                        let live = schema()?;
                        if live.is_platform_managed() || physical_id(&live) != id {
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
                svc.publish_queue(&self.queues, &scope, &c.lease, &intent, &change)?
            }
            (Kind::Table, action, effect) => {
                let plan = match (action, effect) {
                    (Action::Create, Effect::CreateTable { spec, partitions })
                        if spec.name == c.name && !spec.is_platform_managed() =>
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
                        if live.is_platform_managed() || physical_id(&live).0 != id {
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
                svc.publish_table(&scope, &c.lease, intent, plan, placement)?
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
    fn bucket(
        &self,
        scope: &Scope<'_>,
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
                .commit_policy(tables.clone(), scope, &c.lease, intent, parent, plan)
                .map_err(unknown)?
                .ok_or(Error::Unauthorized)?
        } else {
            let owner = BucketImage {
                image: &image,
                table: schema.id,
                guards: &scope.guards,
            };
            self.catalog
                .publish_bucket(tables.clone(), scope, &c.lease, intent, &owner)
                .map_err(unknown)?
        };
        Ok(ServiceReply::Published(id.0))
    }
}
