//! Owner-only publication. The receipt is an ordinary prepared table action,
//! never a vote. Only the guarded DecisionStore CAS can make it visible.
mod queue;
use super::*;
use crate::runtime::microstore_routing::MicroStoreTx2pcResolver;
use contracts::table::{
    AttributeValue, GetItemReq, TableName, TransactWriteAction as Action,
    decision::{
        DecisionId, DecisionPort, DecisionReply, DecisionRequest, MAX_DECISION_PAGE, Outcome,
        guarded_transaction,
    },
    platform_specs::TX_DECISIONS_TABLE,
};
use stack::{
    engine::{Digest, PhysicalId, canonical_json_digest},
    publication::{Descriptor, Intent, Mutation, Preparation, PublicationParticipant, Scope},
    registry::Key,
};
use transport::table_2pc::Table2pcCoordinator;

/// Constructed only at the owning agent. No route accepts actions from clients.
pub struct Publications(Service);

#[derive(Serialize, Deserialize)]
struct Receipt {
    deployment: String,
    decision: DecisionId,
    binding: Digest,
    intent: Digest,
    incarnation: PhysicalId,
    // Reclaim the full descriptor once the journal and participants let go.
    // The bounded identity and result remain a permanent replay fence.
    descriptor: Option<Descriptor>,
}

fn digest(value: &impl Serialize) -> Result<Digest> {
    canonical_json_digest(value).map_err(storage)
}

fn receipt_key(intent: &Intent, region: &str) -> String {
    format!("receipt/{region}/{}", intent.operation_id.as_str())
}

impl Publications {
    pub fn new(router: Arc<MicroStoreTableRouter>) -> Self {
        Self(Service::new(router))
    }

    fn db<'a>(&'a self, scope: &Scope<'_>, intent: &'a Intent) -> Result<Db<'a>> {
        intent.validate(scope).map_err(storage)?;
        segment(&intent.target.account)?;
        validate_target(&intent.target)?;
        // Neither lookup nor recovery may provision a replacement table.
        let name = TableName::parse(STACK_REGISTRY_TABLE).map_err(storage)?;
        let schema = self
            .0
            .router
            .get_table_schema_by_name(&name)
            .map_err(storage)?;
        if !stack_registry_spec().matches_existing(&schema) {
            return Err(storage("registry schema mismatch"));
        }
        Ok(Db {
            table: self.0.router.as_ref(),
            id: schema.id,
            t: &intent.target,
        })
    }

    fn settled(&self, db: &Db<'_>, key: &str) -> Result<Option<Vec<u8>>> {
        let table = self.0.router.engine_for_table(db.id).map_err(storage)?;
        let item = table
            .engine()
            .get_settled_item(&GetItemReq {
                table_id: db.id,
                key: db.key(key),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(storage)?
            .item;
        item.map(|item| payload(&item).map(Vec::from)).transpose()
    }

    fn header(&self, db: &Db<'_>) -> Result<Header> {
        let bytes = self
            .settled(db, &db.dep())?
            .ok_or_else(|| storage("missing deployment"))?;
        let mut h: Header = unpack(&bytes)?;
        // A header written before deployment IDs existed already has a unique
        // revision. Pin that revision on its first publication.
        if h.deployment.is_empty() {
            h.deployment = h.etag.clone();
        }
        Ok(h)
    }

    fn receipt(
        &self,
        db: &Db<'_>,
        h: &Header,
        region: &str,
        intent: &Intent,
    ) -> Result<Option<Receipt>> {
        let Some(raw) = self.settled(db, &receipt_key(intent, region))? else {
            return Ok(None);
        };
        let receipt: Receipt = unpack(&raw)?;
        if h.deployment != receipt.deployment || receipt.intent != digest(&(region, intent))? {
            return Err(storage("publication identity conflict"));
        }
        Ok(Some(receipt))
    }

    /// Read-only. A positive lookup names only the original incarnation.
    /// The owner must use an exact live lookup, never a name fallback.
    /// Absence is definitive for earlier holders after exclusive acquisition.
    pub fn lookup(&self, scope: &Scope<'_>, intent: &Intent) -> Result<Option<PhysicalId>> {
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        let receipt = self.receipt(&db, &h, scope.region, intent)?;
        if self.header(&db)?.etag != h.etag {
            return Err(storage("deployment changed during lookup"));
        }
        Ok(receipt.map(|r| r.incarnation))
    }

    /// A creating owner cannot reconstruct the allocated dataset from
    /// the current name after retirement. Replay the bound intent directly.
    pub(in crate::catalog) fn replay(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
    ) -> Result<Option<PhysicalId>> {
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        h.check(lease, SystemClock.now_ms())?;
        let receipt = self.receipt(&db, &h, scope.region, intent)?;
        let current = self.header(&db)?;
        current.check(lease, SystemClock.now_ms())?;
        if current.etag != h.etag {
            return Err(storage("deployment changed during replay"));
        }
        Ok(receipt.map(|r| r.incarnation))
    }

    /// The owner close is the only mutation. The deployment header participates
    /// as a condition check, so a takeover or receipt commit fences this attempt.
    pub(in crate::catalog) fn close_policy(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        bucket: &contracts::containers::Container,
        close: contracts::containers::ownership::PolicyClose,
    ) -> Result<()> {
        use contracts::table::{TransactWriteReq, platform_specs::auth_resource_policies_spec};
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        h.check(lease, SystemClock.now_ms())?;
        if intent.address.kind != stack::engine::ResourceKind::BucketPolicy
            || bucket.name != intent.name.as_str()
            || self.receipt(&db, &h, scope.region, intent)?.is_some()
            || !auth_resource_policies_spec().matches_existing(
                &self
                    .0
                    .router
                    .get_table_schema(close.table_id())
                    .map_err(storage)?,
            )
        {
            return Err(storage("invalid policy close"));
        }
        let deadline = h
            .lease
            .as_ref()
            .ok_or_else(|| storage("missing lease"))?
            .expires_at_ms;
        let mut req = TransactWriteReq::untokenized(vec![
            Action::ConditionCheck {
                table_id: db.id,
                key: db.key(&db.dep()),
                condition: db::condition("row_etag", Some(AttributeValue::S(h.etag))),
            },
            close.into_action(bucket).map_err(storage)?,
        ]);
        req.client_request_token = Some(token()?);
        db.table
            .transact_write_before(&req, deadline)
            .map_err(storage)
    }

    /// Replay checks current authorization and the complete immutable plan.
    /// No participant is invoked on a successful replay.
    pub fn publish(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        descriptor: &Descriptor,
        owner: &dyn PublicationParticipant,
    ) -> Result<PhysicalId> {
        let intent = &descriptor.intent;
        let db = self.db(scope, intent)?;
        if scope.region != descriptor.region
            || descriptor.incarnation.as_str().trim().is_empty()
            || matches!(&intent.mutation, Mutation::Update(id) | Mutation::Delete(id) if id != &descriptor.incarnation)
        {
            return Err(storage("invalid publication scope or incarnation"));
        }
        let mut h = self.header(&db)?;
        h.check(lease, SystemClock.now_ms())?;
        let deadline = h
            .lease
            .as_ref()
            .ok_or_else(|| storage("missing lease"))?
            .expires_at_ms;
        let binding = digest(descriptor)?;
        if let Some(r) = self.receipt(&db, &h, scope.region, intent)? {
            if r.binding != binding || r.incarnation != descriptor.incarnation {
                return Err(storage("publication descriptor conflict"));
            }
            let current = self.header(&db)?;
            current.check(lease, SystemClock.now_ms())?;
            if current.deployment != h.deployment {
                return Err(storage("deployment replaced"));
            }
            return Ok(r.incarnation);
        }
        let previous = std::mem::replace(&mut h.etag, token()?);
        let revision_digest = digest(&(&h.deployment, &previous, &h.etag))?;
        let attempt = digest(&(&revision_digest, &binding))?;
        let decision = DecisionId::publication(guarded_transaction(attempt.as_str()));
        let receipt = Receipt {
            deployment: h.deployment.clone(),
            decision,
            binding,
            intent: digest(&(scope.region, intent))?,
            incarnation: descriptor.incarnation.clone(),
            descriptor: Some(descriptor.clone()),
        };
        let mut actions = owner.actions(descriptor).map_err(storage)?;
        for action in &actions {
            if action.table_id() == db.id
                || self
                    .0
                    .router
                    .get_table_schema(action.table_id())
                    .map_err(storage)?
                    .name
                    == TX_DECISIONS_TABLE
                || matches!(
                    action,
                    Action::Put {
                        condition: None,
                        ..
                    } | Action::Update {
                        condition: None,
                        ..
                    } | Action::Delete {
                        condition: None,
                        ..
                    }
                )
            {
                return Err(storage("invalid participant action"));
            }
        }
        actions.push(db.write(
            receipt_key(intent, scope.region),
            Some(pack(&receipt)?),
            Some(db::condition("pk", None)),
        ));
        // Every registry writer rotates row_etag. The locked header CAS binds
        // the stored token, holder, deployment and expiry to this revision.
        let mut req = db.prepare(Some(previous), Some(&h), actions)?;
        req.client_request_token = Some(attempt.0);
        let mut voted = None;
        let result = Table2pcCoordinator::publish_before(
            &MicroStoreTx2pcResolver(&self.0.router),
            &req,
            deadline,
            |reservation| {
                let p = Preparation {
                    descriptor: descriptor.clone(),
                    decision: reservation.id,
                    revision_digest: revision_digest.clone(),
                    transaction_digest: reservation.digest,
                };
                owner.prepare(voted.insert(p))
            },
        );
        if let Some(p) = voted {
            let outcome = self.projection(&p)?;
            owner.finalize(&p, outcome).map_err(storage)?;
            if outcome != Outcome::Commit {
                return Err(storage("publication aborted"));
            }
        }
        result.map_err(storage)?;
        Ok(receipt.incarnation)
    }

    /// Missing, unavailable, unmatched and undecided evidence all keep the
    /// reservation fenced. Projection receives only an authoritative outcome.
    pub fn resolve(&self, p: &Preparation) -> Result<Outcome> {
        self.decision(p).map(|(outcome, _)| outcome)
    }

    // The decision can be durable before the ownership and receipt rows
    // are visible. Never expose an active directory entry in this window.
    pub(in crate::catalog) fn projection(&self, p: &Preparation) -> Result<Outcome> {
        let (outcome, settled) = self.decision(p)?;
        if outcome == Outcome::Commit && !settled {
            return Err(storage("publication delivery incomplete"));
        }
        Ok(outcome)
    }

    fn decision(&self, p: &Preparation) -> Result<(Outcome, bool)> {
        let authority = MicroStoreTx2pcResolver(&self.0.router);
        let attempt = digest(&(&p.revision_digest, digest(&p.descriptor)?))?;
        let expected = DecisionId::publication(guarded_transaction(attempt.as_str()));
        if p.decision.logical_key() == expected.logical_key()
            && let DecisionReply::Record(r) = authority
                .decision(&DecisionRequest::Lookup(p.decision))
                .map_err(storage)?
            && r.reservation.id == p.decision
            && r.reservation.digest == p.transaction_digest
            && r.reservation.commit_before_ms.is_some()
            && let Some(outcome) = r.decision
        {
            return Ok((outcome, r.settled()));
        }
        Err(storage("publication decision unknown"))
    }

    /// One bounded owner page per restart/promotion or maintenance tick. The
    /// existing table recovery worker separately drives votes, expiry and ACKs.
    pub fn reconcile(
        &self,
        owner: &dyn PublicationParticipant,
        cursor: &mut Option<Vec<u8>>,
    ) -> Result<usize> {
        let page = owner
            .pending(cursor.as_deref(), MAX_DECISION_PAGE)
            .map_err(storage)?;
        if page.entries.len() > MAX_DECISION_PAGE || page.next.is_some() && page.next <= *cursor {
            return Err(storage("invalid publication page"));
        }
        let mut count = 0;
        let mut failure = None;
        for p in page.entries {
            if let Ok(outcome) = self.projection(&p) {
                match owner.finalize(&p, outcome) {
                    Ok(()) => count += 1,
                    Err(err) => {
                        failure.get_or_insert_with(|| storage(err));
                    }
                }
            }
        }
        // Failed projections retain their durable references. Revisit them
        // after wraparound without starving this page or subsequent pages.
        *cursor = page.next;
        failure.map_or(Ok(count), Err)
    }

    /// One conditional compaction, scheduled by the owner after release.
    /// Journal mutations rotate the same header, fencing concurrent references.
    pub fn compact(
        &self,
        scope: &Scope<'_>,
        intent: &Intent,
        owner: &dyn PublicationParticipant,
    ) -> Result<bool> {
        let db = self.db(scope, intent)?;
        let mut h = self.header(&db)?;
        let Some(mut receipt) = self.receipt(&db, &h, scope.region, intent)? else {
            return Ok(false);
        };
        let Some(descriptor) = receipt.descriptor.take() else {
            return Ok(false);
        };
        let authority = MicroStoreTx2pcResolver(&self.0.router);
        let DecisionReply::Record(record) = authority
            .decision(&DecisionRequest::Lookup(receipt.decision))
            .map_err(storage)?
        else {
            return Err(storage("missing publication decision"));
        };
        if !record.settled()
            || record.decision != Some(Outcome::Commit)
            || db
                .get(&Key::Pending(intent.address.clone()).sk(db.t))?
                .is_some()
            || !owner
                .released(&descriptor, record.reservation.id)
                .map_err(storage)?
        {
            return Ok(false);
        }
        let key = receipt_key(intent, scope.region);
        let compact = pack(&receipt)?;
        receipt.descriptor = Some(descriptor);
        let action = db.write(
            key,
            Some(compact),
            Some(db::condition(
                "payload",
                Some(AttributeValue::B(pack(&receipt)?)),
            )),
        );
        let previous = std::mem::replace(&mut h.etag, token()?);
        let req = db.prepare(Some(previous), Some(&h), vec![action])?;
        self.0
            .router
            .engine_for_table(db.id)
            .map_err(storage)?
            .transact_write(&req)
            .map_err(storage)?;
        Ok(true)
    }
}
