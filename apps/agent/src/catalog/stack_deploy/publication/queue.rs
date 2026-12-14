//! Trusted SQS owner entry points. Callers check ordinary queue permissions
//! on every request and pass the same engine as the agent's SQS extension.
use super::*;
use contracts::table::platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec};
use sqs::{
    SqsEngine,
    catalog::{QueueChange, QueueRecord, SqsCatalog},
};
use stack::{engine::ResourceKind, publication::PendingPage};

// All durable work belongs to Table. There is no separate resource vote,
// projection or recovery index. An absent action is valid only on replay.
struct QueueParticipant(Option<Action>);

impl PublicationParticipant for QueueParticipant {
    fn actions(&self, _: &Descriptor) -> model::Result<Vec<Action>> {
        self.0
            .clone()
            .map(|action| vec![action])
            .ok_or_else(|| model::Error::outcome_unknown("missing queue receipt"))
    }
    fn prepare(&self, _: &Preparation) -> model::Result<()> {
        Ok(())
    }
    fn finalize(&self, _: &Preparation, _: Outcome) -> model::Result<()> {
        Ok(())
    }
    fn pending(&self, _: Option<&[u8]>, _: usize) -> model::Result<PendingPage> {
        Ok(PendingPage {
            entries: vec![],
            next: None,
        })
    }
    fn released(&self, _: &Descriptor, _: DecisionId) -> model::Result<bool> {
        Ok(true)
    }
}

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
    pub(crate) fn queue_plan(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        intent: &Intent,
        change: &QueueChange,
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
        let (id, action) = match self.lookup(scope, intent)? {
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
            QueueParticipant(action),
        ))
    }

    /// The locked lease revision, receipt and conditional queue image share
    /// one deadline-guarded decision. Delete publishes a durable tombstone,
    /// then resumes generation-specific cleanup even after a lost reply.
    pub(crate) fn publish_queue(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        change: &QueueChange,
    ) -> Attempt<PhysicalId> {
        let (descriptor, participant) = self.queue_plan(engine, scope, intent, change)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::sqs::{SqsError, validation::MAX_TAGS_PER_QUEUE};

    fn create(count: usize) -> QueueChange {
        QueueChange::Create {
            attributes: BTreeMap::from([("DelaySeconds".into(), "1".into())]),
            tags: (0..count)
                .map(|i| (format!("tag-{i}"), "value".into()))
                .collect(),
        }
    }

    #[test]
    fn queue_publication_tag_boundary_preserves_request_identity() -> Result<()> {
        let change = create(MAX_TAGS_PER_QUEUE);
        change.validate_shape().map_err(storage)?;
        // Canonical Create digest before moving the tag check.
        assert_eq!(
            digest(&change)?.as_str(),
            "2a757823c90a2a512f00c6b198da01b229a57f37c4f243fdb3c357b71be52645"
        );
        for count in [MAX_TAGS_PER_QUEUE + 1, MAX_TAGS_PER_QUEUE * 100] {
            assert_eq!(
                create(count).validate_shape(),
                Err(SqsError::invalid_param("Exceeded max tags per queue"))
            );
        }
        Ok(())
    }

    #[test]
    fn queue_publication_checks_shape_before_digest_lookup_and_map_clones() {
        // Guard both entry points directly. A late rejection returns the same
        // error, so checking only the result would miss the extra work.
        for (source, entry, check) in [
            (
                include_str!("queue.rs"),
                "fn queue_plan(",
                "change.validate_shape().map_err(storage)?;",
            ),
            (
                include_str!("../../../../../../crates/sqs/src/catalog/publication.rs"),
                "fn queue_action(",
                "change.validate_shape()?;",
            ),
        ] {
            let (_, signature) = source.split_once(entry).unwrap();
            let (_, body) = signature.split_once('{').unwrap();
            assert!(body.trim_start().starts_with(check), "{entry}");
        }
    }
}
