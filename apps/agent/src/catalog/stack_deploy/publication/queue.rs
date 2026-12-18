//! Trusted SQS owner entry points. Callers check ordinary queue permissions
//! on every request and pass the same engine as the agent's SQS extension.
use super::*;
use contracts::table::platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec};
use sqs::{
    SqsEngine,
    catalog::{QueueChange, QueueRecord, SqsCatalog},
};
use stack::engine::ResourceKind;

fn queue_scope(engine: &SqsEngine, scope: &Scope<'_>, intent: &Intent) -> Result<String> {
    intent.validate(scope).map_err(storage)?;
    if intent.address.kind != ResourceKind::Queue {
        return Err(storage("expected queue intent"));
    }
    engine
        .publication_arn(scope.region, &intent.target.account, intent.name.as_str())
        .map_err(storage)
}

fn incarnation(arn: &str, generation: u64) -> PhysicalId {
    PhysicalId::from(format!("{arn}/{generation}"))
}

impl Publications {
    fn queue_plan_from(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        intent: &Intent,
        change: &QueueChange,
        prior: Option<PhysicalId>,
    ) -> Result<(Descriptor, impl PublicationParticipant + use<>)> {
        change.validate_shape().map_err(storage)?;
        let arn = queue_scope(engine, scope, intent)?;
        if !matches!(
            (&intent.mutation, change),
            (Mutation::Create, QueueChange::Create { .. })
                | (Mutation::Update(_), QueueChange::Attributes { .. })
                | (Mutation::Delete(_), QueueChange::Delete { .. })
        ) {
            return Err(storage("queue mutation mismatch"));
        }
        // Bind the typed request, including its expected revision. Server
        // timestamps and the candidate generation must not change a replay.
        let owner_digest =
            model::hex::decode_array_lower::<32>(digest(change)?.as_str(), "invalid queue digest")
                .map_err(storage)?;
        let (id, action) = match prior {
            Some(original) => {
                self.queue_row(engine, intent)?;
                (original, None)
            }
            None => {
                let (row, action) = engine
                    .queue_action(&intent.target.account, intent.name.as_str(), change)
                    .map_err(storage)?;
                let schema = self
                    .0
                    .router
                    .get_table_schema(action.table_id())
                    .map_err(storage)?;
                if !sqs_queues_spec().matches_existing(&schema) {
                    return Err(storage("queue schema mismatch"));
                }
                (incarnation(&arn, row.generation), Some(action))
            }
        };
        Ok((
            Descriptor {
                intent: intent.clone(),
                region: scope.region.to_owned(),
                incarnation: id,
                owner_digest,
            },
            TableParticipant(action.map(|a| vec![a])),
        ))
    }

    /// The locked lease revision, receipt and conditional queue image share
    /// one deadline-guarded decision. Delete publishes a durable tombstone,
    /// then resumes generation-specific cleanup even after a lost reply.
    pub(super) fn publish_queue_from(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        change: &QueueChange,
        prior: Option<PhysicalId>,
    ) -> Attempt<PhysicalId> {
        let (descriptor, participant) =
            self.queue_plan_from(engine, scope, intent, change, prior)?;
        let id = self.attempt(scope, lease, &descriptor, &participant)?;
        if let QueueChange::Delete { revision } = change {
            let pk = SqsCatalog::queue_pk(&intent.target.account, intent.name.as_str());
            let generation = id
                .as_str()
                .rsplit_once('/')
                .and_then(|(_, n)| n.parse().ok())
                .ok_or_else(|| storage("invalid queue incarnation"))?;
            // Pass the committed incarnation to SQS. Its cell revokes send
            // admission before cleanup even when this agent has no resident.
            engine
                .finish_queue_delete(
                    &pk,
                    generation,
                    revision
                        .checked_add(1)
                        .ok_or_else(|| storage("invalid queue revision"))?,
                )
                .map_err(storage)?;
        }
        Ok(id)
    }

    /// Read-only, including after promotion. A retained receipt never
    /// supplies the URL, attributes or dependency bindings of a replacement.
    pub fn recover_queue_create(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        intent: &Intent,
    ) -> Result<Option<(PhysicalId, QueueRecord)>> {
        self.recorded_queue(engine, scope, intent, self.lookup(scope, intent)?)
    }

    pub(super) fn recorded_queue(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        intent: &Intent,
        recorded: Option<PhysicalId>,
    ) -> Result<Option<(PhysicalId, QueueRecord)>> {
        let arn = queue_scope(engine, scope, intent)?;
        if intent.mutation != Mutation::Create {
            return Err(storage("expected queue create"));
        }
        let Some(id) = recorded else { return Ok(None) };
        Ok(self
            .queue_row(engine, intent)?
            .filter(|r| !r.deleting && r.queue_arn == arn && incarnation(&arn, r.generation) == id)
            .map(|r| (id, r)))
    }

    fn queue_row(&self, engine: &SqsEngine, intent: &Intent) -> Result<Option<QueueRecord>> {
        let name = TableName::parse(SQS_QUEUES_TABLE).map_err(storage)?;
        let schema = self
            .0
            .router
            .get_table_schema_by_name(&name)
            .map_err(storage)?;
        if !sqs_queues_spec().matches_existing(&schema) {
            return Err(storage("queue schema mismatch"));
        }
        let row = engine
            .published_queue(schema.id, &intent.target.account, intent.name.as_str())
            .map_err(storage)?;
        if row.as_ref().is_some_and(|r| r.policy.is_some()) {
            return Err(storage("queue policy cannot be fenced"));
        }
        Ok(row)
    }
}
