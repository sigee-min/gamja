//! Bucket, bucket-policy, and auto-index publication ownership.
use super::{super::Receipt, Call, json_digest, transition::unknown};
use crate::catalog::Catalog;
use contracts::{
    containers::{
        Container,
        ownership::{BucketOwnership, OwnerSource},
    },
    stack_rpc::{
        bucket::Projection,
        mutation::{Action, Effect, EpochGuards, Kind, LiveBinding, ServiceReply},
    },
    table::{TableId, TransactWriteAction, platform_specs::auth_resource_policies_spec},
};
use model::{ChunkId, Error, Result};

pub(super) fn verify_retirement(
    db: &super::super::Db<'_>,
    c: &super::MutationContext,
    intent: &super::Intent,
    destroy: bool,
) -> Result<()> {
    use stack::{
        engine::{DeletionPolicy, PendingOp, ResourceAddr, ResourceKind},
        registry::{Key, Row},
    };
    let read = |key: Key| -> Result<Option<Row>> {
        let row = db
            .get(&key.sk(&c.target))
            .map_err(unknown)?
            .map(|data| super::super::unpack(&data))
            .transpose()
            .map_err(unknown)?;
        if row.as_ref().is_some_and(|r| !key.matches_row(r)) {
            return Err(Error::Unauthorized);
        }
        Ok(row)
    };
    let addr = &intent.address;
    let Some(Row::Pending(p)) = read(Key::Pending(addr.clone()))? else {
        return Err(Error::Unauthorized);
    };
    let PendingOp::DisableRetain { id } = p.op else {
        return Err(Error::Unauthorized);
    };
    let parent = ResourceAddr::new(ResourceKind::Bucket, &c.logical);
    let Some(Row::Inventory(_, bucket)) = read(Key::Inventory(parent.clone()))? else {
        return Err(Error::Unauthorized);
    };
    let item = match read(Key::Inventory(addr.clone()))? {
        Some(Row::Inventory(_, i)) if i.id == id => i,
        _ => match read(Key::Retirement(addr.clone(), id.clone()))? {
            Some(Row::Retirement(r)) => r.old,
            _ => return Err(Error::Unauthorized),
        },
    };
    let evidence = &p.desired["publication"];
    if p.operation_id != intent.operation_id
        || p.physical != intent.name
        || item.physical != intent.name
        || bucket.physical != intent.name
        || bucket.id != id
        || (destroy && bucket.deletion != DeletionPolicy::Retain)
        || p.bindings != item.bindings
        || !matches!(p.bindings.as_slice(), [b] if b.addr == parent && b.id == id)
        || evidence["destroy"] != destroy
        || evidence["bucket"] != id.as_str()
        || evidence["revision"].as_u64() != c.expected_revision
        || c.dependencies["bucket"] != id.as_str()
        || evidence["incarnation"] != c.dependencies["incarnation"]
        || evidence["targetTable"] != c.dependencies["targetTable"]
        || evidence["generation"]
            .as_u64()
            .map(|n| n.to_string())
            .as_ref()
            != c.dependencies.get("generation")
        || evidence["bucketGeneration"]
            .as_u64()
            .map(|n| n.to_string())
            .as_ref()
            != c.dependencies.get("bucketGeneration")
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

struct BucketImage<'a>(&'a Projection, TableId, &'a EpochGuards);

impl BucketOwnership for BucketImage<'_> {
    fn activate(
        &self,
        _: OwnerSource,
        bucket: &Container,
        _: &str,
    ) -> Result<(String, TransactWriteAction)> {
        self.0.activate(bucket, self.1, self.2)
    }
    fn remove(
        &self,
        _: OwnerSource,
        bucket: &Container,
        _: &str,
    ) -> Result<Vec<TransactWriteAction>> {
        self.0.retire(bucket, self.1, self.2)
    }
}

fn recovered(incarnation: String, revision: u64, generation: u64) -> ServiceReply {
    ServiceReply::Recovered {
        incarnation,
        revision,
        binding: LiveBinding::Bucket { generation },
    }
}

pub(super) fn execute(
    call: &Call<'_>,
    catalog: &Catalog,
    effect: Effect,
    prior: Option<Receipt>,
) -> Result<ServiceReply> {
    let (c, scope, intent) = (call.ctx, call.scope, call.intent);
    let bucket_dep = || c.dependencies.get("bucket").ok_or(Error::Unauthorized);
    if c.kind == Kind::AutoIndex {
        let request = match (&c.action, &effect) {
            (Action::Recover, Effect::Recover) => None,
            (Action::Delete(_), Effect::Delete) if c.payload == ChunkId::from_bytes(b"").0 => None,
            (
                Action::Create | Action::Update(_) | Action::DisableRetain(_),
                Effect::AutoIndex(req),
            ) => {
                req.validate()?;
                if req.bucket != c.name || json_digest(req)? != c.payload {
                    return Err(Error::Unauthorized);
                }
                Some(req.as_ref())
            }
            _ => return Err(Error::Unauthorized),
        };
        if let Some(receipt) = prior {
            if c.retains_index() {
                let owner = call
                    .registry
                    .bucket_owner(catalog)
                    .index_plan(scope, intent, c, request, true)?;
                if receipt.incarnation != owner.descriptor()?.incarnation {
                    return Err(Error::Unauthorized);
                }
                call.check_deadline()?;
                return Ok(ServiceReply::Published(receipt.incarnation.0));
            }
            let id = bucket_dep()?;
            let (_, parent) = catalog.bound_parent(scope, intent, id)?;
            let instance = parent.container.bucket_instance()?;
            c.check_bucket_binding(instance)?;
            call.check_deadline()?;
            if receipt.incarnation.as_str() != id {
                return Err(Error::Unauthorized);
            }
            return Ok(if c.action == Action::Recover {
                // Recover is create-only: newly bound configurations start at revision 1.
                recovered(receipt.incarnation.0, 1, instance.owner_generation)
            } else {
                ServiceReply::Published(receipt.incarnation.0)
            });
        }
        let owner = call
            .registry
            .bucket_owner(catalog)
            .index_plan(scope, intent, c, request, false)?;
        return Ok(ServiceReply::Published(
            call.registry
                .attempt(scope, call.lease, owner.descriptor()?, &owner)?
                .0,
        ));
    }
    let tables = &call.registry.0.router;
    let policy = c.kind == Kind::BucketPolicy;
    let parent = || {
        let id = bucket_dep()?;
        if matches!(&c.action, Action::Delete(o) | Action::Update(o) if o != id) {
            return Err(Error::Unauthorized);
        }
        catalog.bound_parent(scope, intent, id)
    };
    if let Some(receipt) = prior {
        let id = receipt.incarnation;
        let (_, bound) = catalog.bound_parent(scope, intent, id.as_str())?;
        let revision = if policy {
            receipt.policy_revision.ok_or(Error::Unauthorized)?
        } else {
            bound.container.revision
        };
        call.check_deadline()?;
        return Ok(recovered(
            id.0,
            revision,
            bound.container.bucket_instance()?.owner_generation,
        ));
    }
    if matches!(effect, Effect::InspectBucket) {
        return Ok(ServiceReply::Candidate(if policy {
            parent()?.1.container
        } else {
            // Reject unbound deletes before revealing candidate emptiness.
            if let Action::Delete(id) = &c.action {
                catalog.bound_parent(scope, intent, id)?;
            }
            let Some((_, bucket)) = catalog.candidate(intent)? else {
                return Ok(ServiceReply::BucketNotEmpty);
            };
            bucket
        }));
    }
    let Effect::Bucket(image) = effect else {
        return Err(Error::Unauthorized);
    };
    let table_id = Call::resolve_table(call.registry, auth_resource_policies_spec())?;
    let id = if policy {
        let parent = parent()?;
        let plan = image.plan(
            &parent.1.container,
            table_id,
            &scope.guards,
            c.action == Action::Create,
            matches!(c.action, Action::Delete(_)),
        )?;
        catalog
            .commit_policy(tables.clone(), scope, call.lease, intent, parent, plan)
            .map_err(unknown)?
            .ok_or(Error::Unauthorized)?
    } else {
        let owner = BucketImage(&image, table_id, &scope.guards);
        catalog
            .publish_bucket(tables.clone(), scope, call.lease, intent, &owner)
            .map_err(unknown)?
    };
    Ok(ServiceReply::Published(id.0))
}
