//! Only the signed trigger's function rule can change. The comparison and
//! transaction predicate refer to the same settled document revision.
use super::*;
use contracts::{
    notification::{BucketNotificationConfig, Document, canonical_function_target},
    stack_rpc::mutation::MutationContext,
    table::{PlatformTableClient, TablePort, platform_specs::s3_notifications_spec},
};

fn foreign(mut cfg: BucketNotificationConfig, owned: &str) -> Result<BucketNotificationConfig> {
    let mut ids = std::collections::BTreeSet::new();
    for id in cfg
        .queue_configurations
        .iter()
        .filter_map(|r| r.id.as_deref())
    {
        if id == owned || !ids.insert(id) {
            return Err(changed());
        }
    }
    for id in cfg
        .function_configurations
        .iter()
        .filter_map(|r| r.id.as_deref())
    {
        if !ids.insert(id) {
            return Err(changed());
        }
    }
    cfg.function_configurations
        .retain(|r| r.id.as_deref() != Some(owned));
    Ok(cfg)
}

impl Buckets<'_> {
    pub(crate) fn notification_plan(
        mut self,
        scope: &Scope<'_>,
        intent: &Intent,
        c: &MutationContext,
        mut cfg: BucketNotificationConfig,
    ) -> Result<Self> {
        let id = c.dependencies.get("bucket").ok_or(Error::Unauthorized)?;
        let (epoch, record) = self.catalog.bound_parent(scope, intent, id)?;
        let instance = record.container.bucket_instance()?;
        c.check_bucket_binding(instance)?;
        let tables = self.services.as_ref().ok_or_else(changed)?.tables.clone();
        let table_id = PlatformTableClient::new(tables.clone(), tables.clone())
            .ensure_table(&s3_notifications_spec())?;
        let row = tables.get_settled_item(&Document::read(table_id, &c.name))?;
        let current = Document::decode(row.item)?;
        if Some(current.revision) != c.expected_revision {
            return Err(changed());
        }
        let owned = format!("stack:{}:{}", intent.target.stack, c.logical);
        for r in &mut cfg.function_configurations {
            if r.bucket_generation.is_some()
                || r.events.is_empty()
                || canonical_function_target(&r.function_arn).as_ref() != Some(&r.function_arn)
            {
                return Err(Error::Unauthorized);
            }
            r.bucket_generation = Some(format!("{id}:{}", instance.owner_generation));
        }
        if foreign(current.config.clone(), &owned)? != foreign(cfg.clone(), &owned)? {
            return Err(changed());
        }
        let (item, condition) = current.replace(&c.name, &cfg)?;
        let actions = vec![Action::Put {
            table_id,
            item,
            condition: Some(condition),
        }];
        let descriptor = Descriptor {
            intent: intent.clone(),
            region: scope.region.into(),
            incarnation: PhysicalId(id.clone()),
            owner_digest: ChunkId::from_bytes(&encode(&(epoch, &record, &actions))?).0,
        };
        self.plan = Some(Plan {
            claim: None,
            descriptor,
            record,
            epoch,
            actions,
        });
        Ok(self)
    }
}
