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
    #[cfg(test)]
    pub(crate) fn queue_plan(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        intent: &Intent,
        change: &QueueChange,
    ) -> Result<(Descriptor, impl PublicationParticipant + use<>)> {
        change.validate_shape().map_err(storage)?;
        self.queue_plan_from(engine, scope, intent, change, self.lookup(scope, intent)?)
    }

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

    #[cfg(test)]
    pub(crate) fn publish_queue(
        &self,
        engine: &SqsEngine,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        change: &QueueChange,
    ) -> Attempt<PhysicalId> {
        change.validate_shape().map_err(storage)?;
        let prior = self.replay(scope, lease, intent)?.map(|r| r.incarnation);
        self.publish_queue_from(engine, scope, lease, intent, change, prior)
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
    fn queue_publication_rejects_oversized_shape_before_scope_lookup_or_cloning() {
        use crate::catalog::stack_branch::tests::K4Fixture;
        use contracts::stack_rpc::mutation::EpochGuards;
        use sqs::SqsConfig;
        use stack::{
            engine::{Digest, Lease, PhysicalName, ResourceAddr, StackTarget},
            publication::Caller,
        };
        use std::sync::Arc;

        let fixture = K4Fixture::open_new(1000);
        let router = fixture.tables();
        let svc = Publications::new(router.clone());
        let dir = tempfile::tempdir().unwrap();
        let group =
            volume::device::Group::create_image(dir.path().join("sqs.img"), 32 << 20).unwrap();
        let store = Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
        let slab: Arc<dyn contracts::slab::SlabPort> = Arc::new(
            replication::slab::SlabFabric::open_embedded_image(
                dir.path().join("slabs.img"),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                None,
            )
            .unwrap(),
        );
        let sqs = SqsEngine::open(
            store,
            slab,
            router.clone(),
            router,
            SqsConfig {
                region: "east".into(),
                ..Default::default()
            },
        );
        let oversized = create(MAX_TAGS_PER_QUEUE + 1);
        // Deliberately invalid scope/intent/lease and unprovisioned registry table:
        // if lookup, replay, scope validation, or mutation matching ran first,
        // each call would return a different error than the shape violation.
        let bad_scope = Scope {
            region: "wrong-region",
            principal: Caller::Gateway {
                account: "",
                arn: "",
                userid: "",
            },
            guards: EpochGuards::new(None, None, None, None, u64::MAX).unwrap(),
        };
        let zero = Digest::from("0".repeat(64));
        let bad_intent = Intent {
            target: StackTarget::new("", "shop", "main"),
            address: ResourceAddr {
                kind: ResourceKind::Bucket,
                logical: "orders".into(),
            },
            name: PhysicalName::from("orders"),
            mutation: Mutation::Delete(PhysicalId::from("stale")),
            operation_id: zero.clone(),
            digest: zero,
        };
        let bad_lease = Lease {
            holder: "other".into(),
            token: "invalid".into(),
            expires_at_ms: 0,
        };

        for err in [
            svc.queue_plan(&sqs, &bad_scope, &bad_intent, &oversized)
                .err()
                .expect("queue_plan must reject oversized shape before lookup"),
            svc.queue_plan_from(&sqs, &bad_scope, &bad_intent, &oversized, None)
                .err()
                .expect("queue_plan_from must reject oversized shape before queue_scope"),
        ] {
            assert!(
                err.to_string().contains("Exceeded max tags per queue"),
                "expected early shape rejection, got: {err}"
            );
        }

        for failure in [
            svc.publish_queue(&sqs, &bad_scope, &bad_lease, &bad_intent, &oversized)
                .expect_err("publish_queue must reject oversized shape before replay"),
            svc.publish_queue_from(&sqs, &bad_scope, &bad_lease, &bad_intent, &oversized, None)
                .expect_err("publish_queue_from must reject oversized shape before queue_scope"),
        ] {
            assert!(
                matches!(
                    failure,
                    PublicationFailure::Unconfirmed(ref err)
                        if err.to_string().contains("Exceeded max tags per queue")
                ),
                "expected early shape rejection, got: {failure:?}"
            );
        }

        // SqsEngine::queue_action must reject oversized shape before publication_arn
        // (which rejects empty namespace / slash name with AccessDenied) and map clones.
        assert_eq!(
            sqs.queue_action("", "bad/name", &oversized).err(),
            Some(SqsError::invalid_param("Exceeded max tags per queue"))
        );
    }
}
