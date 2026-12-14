//! A policy operation reserves its existing parent, never a new dataset.
//! Recovery uses the same pending index and decision proof as bucket retirement.
use super::*;
use contracts::{
    authz::AuthMethod,
    containers::ownership::{BucketPolicy, PolicyPlan, PolicyWrite},
    iam_actions::s3,
};
use stack::engine::canonical_json_digest;

impl Catalog {
    pub(crate) fn publish_policy(
        &self,
        tables: Arc<MicroStoreTableRouter>,
        scope: &Scope<'_>,
        lease: Option<&Lease>,
        intent: &Intent,
        write: &PolicyWrite,
        adapter: &dyn BucketPolicy,
    ) -> std::result::Result<Option<PhysicalId>, StateError> {
        use crate::catalog::stack_deploy::storage;
        let svc = Publications::new(tables.clone());
        let mut failed_close = None;
        loop {
            let parent = self
                .policy_parent(scope, intent, write, adapter, lease.is_none())
                .map_err(storage)?;
            let receipt = match lease {
                Some(lease) => svc.replay(scope, lease, intent)?,
                None => svc.lookup(scope, intent)?,
            };
            if receipt
                .as_ref()
                .is_some_and(|id| id.as_str() != write.parent_id)
            {
                return Err(storage("policy receipt parent conflict"));
            }
            let Some(lease) = lease.filter(|_| receipt.is_none()) else {
                return Ok(receipt);
            };
            let bucket = &parent.1.container;
            let pending = || storage(contracts::containers::ownership::publication_pending());
            match adapter
                .actions(owner_source(&tables), bucket, scope.principal, write)
                .map_err(storage)?
            {
                PolicyPlan::Draining => return Err(pending()),
                PolicyPlan::Close(close) => {
                    if let Some(error) = failed_close {
                        return Err(error);
                    }
                    match svc.close_policy(scope, lease, intent, bucket, *close) {
                        Ok(()) => return Err(pending()),
                        // A conflicting or lost reply is not evidence of a close.
                        // Recheck settled state once, including scope and receipt.
                        Err(error) => failed_close = Some(error),
                    }
                }
                PolicyPlan::Publish(actions) => {
                    let owner =
                        Buckets::policy(self, tables, scope, intent, write, actions, parent)
                            .map_err(storage)?;
                    return svc
                        .publish(scope, lease, owner.descriptor().map_err(storage)?, &owner)
                        .map(Some);
                }
            }
        }
    }

    fn policy_parent(
        &self,
        scope: &Scope<'_>,
        intent: &Intent,
        write: &PolicyWrite,
        adapter: &dyn BucketPolicy,
        lookup: bool,
    ) -> Result<(u64, ContainerRecord)> {
        intent.validate(scope)?;
        if scope.principal.auth_method() != AuthMethod::SigV4
            || intent.address.kind != ResourceKind::BucketPolicy
            || canonical_json_digest(write).map_err(|_| changed())? != intent.digest
        {
            return Err(Error::Unauthorized);
        }
        let action = match (
            &intent.mutation,
            write.expected_revision,
            write.document.is_some(),
        ) {
            (Mutation::Create, None, true) => s3::PUT_BUCKET_POLICY,
            (Mutation::Update(id), Some(1..), true) if id.as_str() == write.parent_id => {
                s3::PUT_BUCKET_POLICY
            }
            (Mutation::Delete(id), Some(1..), false) if id.as_str() == write.parent_id => {
                s3::DELETE_BUCKET_POLICY
            }
            _ => return Err(changed()),
        };
        let name = intent.name.as_str();
        contracts::validation::validate_bucket_name(name)?;
        let (epoch, record) = {
            let _guard = self.mutation.lock();
            self.refresh_from_store_locked()?;
            let control: ControlRecord =
                decode(&self.records.load(CONTROL_KEY)?.ok_or_else(changed)?)?;
            let mut record: ContainerRecord = decode(
                &self
                    .records
                    .load(&container_key(Kind::Bucket, name))?
                    .ok_or_else(changed)?,
            )?;
            let c = &record.container;
            record.phase = Reservation::Policy
                .reserve(Some(record.phase))
                .ok_or(Error::Unauthorized)?;
            if !record.matches_identity(Kind::Bucket, name)
                || c.bucket_instance_id() != write.parent_id
                || c.creation_token.as_deref().is_none_or(str::is_empty)
                || self.records.load(&binding_key(name))?
                    != Some(encode(&(
                        &intent.target.account,
                        scope.region,
                        PhysicalId(write.parent_id.clone()),
                    ))?)
            {
                return Err(Error::Unauthorized);
            }
            (control.epoch, record)
        };
        adapter.authorize(
            scope.principal,
            &record.container,
            if lookup {
                s3::GET_BUCKET_POLICY
            } else {
                action
            },
        )?;
        Ok((epoch, record))
    }
}

// Auth table resolution normally allows provisioning or migration. A stack
// policy plan may only inspect the existing tables, even on its first read.
struct ExistingPolicyTables(Arc<MicroStoreTableRouter>);

impl contracts::table::PlatformTableEnsurePort for ExistingPolicyTables {
    fn ensure_platform_tables(
        &self,
        req: &contracts::table::EnsurePlatformTablesRequest,
    ) -> Result<contracts::table::EnsurePlatformTablesReply> {
        use contracts::table::{
            EnsurePlatformTablesReply, EnsuredPlatformTable, TableName,
            platform_specs::auth_policies_spec,
        };
        req.validate()?;
        let [spec] = req.tables.as_slice() else {
            return Err(changed());
        };
        if spec != &auth_resource_policies_spec() && spec != &auth_policies_spec() {
            return Err(Error::Unauthorized);
        }
        let schema = self
            .0
            .get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
        if !spec.matches_existing(&schema) {
            return Err(changed());
        }
        Ok(EnsurePlatformTablesReply {
            tables: vec![EnsuredPlatformTable {
                table_id: schema.id,
                name: schema.name,
                service: spec.service,
                created: false,
            }],
        })
    }
}

fn owner_source(tables: &Arc<MicroStoreTableRouter>) -> OwnerSource {
    let router = tables.clone();
    OwnerSource {
        schema: Arc::new(ExistingPolicyTables(tables.clone())),
        read: Arc::new(move |req| {
            router
                .engine_for_table(req.table_id)?
                .engine()
                .get_settled_item(req)
        }),
    }
}

impl<'a> Buckets<'a> {
    #[cfg(test)]
    pub(crate) fn plan_policy(
        catalog: &'a Catalog,
        tables: Arc<MicroStoreTableRouter>,
        scope: &Scope<'_>,
        intent: &Intent,
        write: &PolicyWrite,
        adapter: &dyn BucketPolicy,
    ) -> Result<Self> {
        let parent = catalog.policy_parent(scope, intent, write, adapter, false)?;
        let PolicyPlan::Publish(actions) = adapter.actions(
            owner_source(&tables),
            &parent.1.container,
            scope.principal,
            write,
        )?
        else {
            return Err(changed());
        };
        Self::policy(catalog, tables, scope, intent, write, actions, parent)
    }
    fn policy(
        catalog: &'a Catalog,
        tables: Arc<MicroStoreTableRouter>,
        scope: &Scope<'_>,
        intent: &Intent,
        write: &PolicyWrite,
        actions: Vec<Action>,
        parent: (u64, ContainerRecord),
    ) -> Result<Self> {
        let (epoch, record) = parent;
        let [
            Action::Put {
                table_id,
                condition: Some(_),
                ..
            },
            mutation,
            Action::Put {
                condition: Some(_), ..
            },
        ] = actions.as_slice()
        else {
            return Err(changed());
        };
        if !auth_resource_policies_spec().matches_existing(&tables.get_table_schema(*table_id)?)
            || actions.iter().any(|a| a.table_id() != *table_id)
            || !matches!(
                (mutation, write.document.is_some()),
                (
                    Action::Put {
                        condition: Some(_),
                        ..
                    },
                    true
                ) | (
                    Action::Delete {
                        condition: Some(_),
                        ..
                    },
                    false
                )
            )
        {
            return Err(changed());
        }
        let descriptor = Descriptor {
            intent: intent.clone(),
            region: scope.region.into(),
            incarnation: PhysicalId(write.parent_id.clone()),
            owner_digest: ChunkId::from_bytes(&encode(&(epoch, &record, &actions))?).0,
        };
        Ok(Self {
            catalog,
            plan: Some(Plan {
                descriptor,
                record,
                epoch,
                actions,
            }),
        })
    }
}
