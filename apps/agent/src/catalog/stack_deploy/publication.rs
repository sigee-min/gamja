//! Owner-only publication. The receipt is an ordinary prepared table action,
//! never a vote. Only the guarded DecisionStore CAS can make it visible.
mod queue;
mod service;
pub use service::Owners;
mod tables;
use super::*;
use crate::runtime::microstore_routing::{MicroStoreTx2pcResolver, PlatformTx};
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
pub(in crate::catalog) struct Receipt {
    deployment: String,
    decision: DecisionId,
    binding: Digest,
    policy_revision: Option<u64>,
    intent: Digest,
    pub(in crate::catalog) incarnation: PhysicalId,
    // Reclaim the full descriptor once the journal and participants let go.
    // The bounded identity and result remain a permanent replay fence.
    descriptor: Option<Descriptor>,
}

// All durable work belongs to Table. There is no separate resource vote,
// projection or recovery index. An absent action is valid only on replay.
pub(super) struct TableParticipant(pub(super) Option<Vec<Action>>);

impl PublicationParticipant for TableParticipant {
    fn actions(&self, _: &Descriptor) -> model::Result<Vec<Action>> {
        self.0
            .clone()
            .ok_or_else(|| model::Error::outcome_unknown("missing publication receipt"))
    }
    fn prepare(&self, _: &Preparation) -> model::Result<()> {
        Ok(())
    }
    fn finalize(&self, _: &Preparation, _: Outcome) -> model::Result<()> {
        Ok(())
    }
    fn pending(
        &self,
        _: Option<&[u8]>,
        _: usize,
    ) -> model::Result<stack::publication::PendingPage> {
        Ok(stack::publication::PendingPage {
            entries: vec![],
            next: None,
        })
    }
    fn released(&self, _: &Descriptor, _: DecisionId) -> model::Result<bool> {
        Ok(true)
    }
}

fn digest(value: &impl Serialize) -> Result<Digest> {
    canonical_json_digest(value).map_err(storage)
}

// Reserve the same operation slot as the terminal receipt. A pending tuple
// cannot decode as a receipt, and only this exact caller/plan can resume it.
fn pending_drop(h: &Header, region: &str, intent: &Intent) -> Result<Vec<u8>> {
    pack(&("rdb-drop-v1", &h.deployment, digest(&(region, intent))?))
}

fn database_delete(intent: &Intent) -> bool {
    intent.address.kind == stack::engine::ResourceKind::RdbDatabase
        && matches!(intent.mutation, Mutation::Delete(_))
}

fn receipt_key(intent: &Intent, region: &str) -> String {
    format!("receipt/{region}/{}", intent.operation_id.as_str())
}

#[derive(Debug)]
pub(crate) enum PublicationFailure {
    FunctionRejected,
    Denied,
    SecondBoundaryExpired,
    Unconfirmed(StateError),
}

impl From<StateError> for PublicationFailure {
    fn from(error: StateError) -> Self {
        Self::Unconfirmed(error)
    }
}

type Attempt<T> = std::result::Result<T, PublicationFailure>;

impl Header {
    fn check_publication(&self, lease: &Lease, now: u64) -> Result<u64> {
        self.require_apply()?;
        self.check_snapshot(lease, now)
    }
    fn check_snapshot(&self, lease: &Lease, now: u64) -> Result<u64> {
        if now >= lease.expires_at_ms {
            return Err(StateError::LeaseLost {
                holder: lease.holder.clone(),
            });
        }
        let live = self.check(lease, now)?;
        Ok(live.expires_at_ms.min(lease.expires_at_ms))
    }
}

impl Publications {
    pub fn new(router: Arc<MicroStoreTableRouter>) -> Self {
        Self(Service::new(router))
    }

    pub(crate) fn bucket_owner<'a>(
        &self,
        catalog: &'a crate::catalog::Catalog,
    ) -> crate::catalog::bucket::Buckets<'a> {
        crate::catalog::bucket::Buckets::recovery(catalog).with_services(self.0.router.clone())
    }

    fn db<'a>(&'a self, scope: &Scope<'_>, intent: &'a Intent) -> Result<Db<'a>> {
        intent.validate(scope).map_err(storage)?;
        self.target_db(&intent.target)
    }

    fn target_db<'a>(&'a self, target: &'a StackTarget) -> Result<Db<'a>> {
        segment(&target.account)?;
        target.validate_target().map_err(storage)?;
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
            t: target,
        })
    }

    // Called from the participant vote with the deployment header already
    // reserved. Every journal change, including orphaning, needs that header.
    pub(in crate::catalog) fn verify_adoption(&self, d: &Descriptor) -> Result<()> {
        use stack::engine::{DeletionPolicy, ResourceAddr, ResourceKind};
        let target = &d.intent.target;
        let db = self.target_db(target)?;
        let addr = ResourceAddr::new(ResourceKind::Bucket, &d.intent.address.logical);
        let inventory = Key::Inventory(addr.clone()).sk(target);
        let (owner, compact) =
            Key::Owner(ResourceKind::Bucket, d.incarnation.clone()).encode_key(target);
        let denied = || storage("missing retained bucket adoption");
        let row = self.settled(&db, &inventory)?.ok_or_else(denied)?;
        if !matches!(unpack::<Row>(&row)?, Row::Inventory(a, item)
            if a == addr && item.adopted && item.deletion == DeletionPolicy::Retain
                && item.id == d.incarnation && item.physical == d.intent.name)
            || self
                .settled(&db, &Key::Pending(addr.clone()).sk(target))?
                .is_some()
            || self.settled(&db, &owner)?
                != Some(pack(&db.owner(addr, compact.then_some(&d.incarnation)))?)
        {
            return Err(denied());
        }
        Ok(())
    }

    fn settled(&self, db: &Db<'_>, key: &str) -> Result<Option<Vec<u8>>> {
        let table = self.0.router.engine_for_table(db.id).map_err(storage)?;
        // A settled local snapshot alone cannot prove absence on a demoted replica.
        let runtime = table.pool_runtime();
        runtime.read_fence().map_err(storage)?;
        if runtime.is_follower() {
            return Err(storage("registry replica is not primary"));
        }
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
        unpack(&bytes)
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
        if database_delete(intent) && raw == pending_drop(h, region, intent)? {
            return Ok(None);
        }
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
        if receipt.is_some() && scope.guards.is_operator() {
            self.publish_under_header(scope, &db, &h, u64::MAX, None)?;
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
    ) -> Result<Option<Receipt>> {
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        self.replay_at(scope, lease, intent, &db, &h)
    }

    fn replay_at(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        db: &Db<'_>,
        h: &Header,
    ) -> Result<Option<Receipt>> {
        h.check_snapshot(lease, self.0.router.decision_clock.now_ms())?;
        let receipt = self.receipt(db, h, scope.region, intent)?;
        let current = self.header(db)?;
        current.check_snapshot(lease, self.0.router.decision_clock.now_ms())?;
        if current.etag != h.etag {
            return Err(storage("deployment changed during replay"));
        }
        if receipt.is_some() && scope.guards.is_operator() {
            self.publish_under_header(scope, db, &current, lease.expires_at_ms, None)?;
        }
        Ok(receipt)
    }

    // Resolve against the existing catalog only. Publication must never
    // provision a table to manufacture a matching absent preimage.
    fn guarded(
        &self,
        scope: &Scope<'_>,
        actions: Vec<Action>,
        deadline: u64,
    ) -> Result<(Vec<Action>, u64)> {
        scope
            .guards
            .guard(actions, deadline, |spec| {
                let schema = self
                    .0
                    .router
                    .get_table_schema_by_name(&TableName::parse(&spec.name)?)?;
                if !spec.matches_existing(&schema) {
                    return Err(model::Error::Unauthorized);
                }
                Ok(schema.id)
            })
            .map_err(storage)
    }

    // Keep the deployment, exact operation, live IAM predicates, admin and
    // closing catalog row reserved throughout one bounded owner mutation.
    fn database_step(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        close: bool,
        mut actions: Vec<Action>,
        effect: &mut dyn FnMut(model::KvCommitDeadline) -> model::Result<()>,
    ) -> Result<()> {
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        let deadline = h.check_publication(lease, self.0.router.decision_clock.now_ms())?;
        let pending = pending_drop(&h, scope.region, intent)?;
        let slot = receipt_key(intent, scope.region);
        actions.push(if close {
            db.write(slot, Some(pending), Some(db::condition("pk", None)))
        } else {
            Action::ConditionCheck {
                table_id: db.id,
                key: db.key(&slot),
                condition: db::condition("payload", Some(AttributeValue::B(pending))),
            }
        });
        actions.push(Action::ConditionCheck {
            table_id: db.id,
            key: db.key(&db.dep()),
            condition: db::condition("row_etag", Some(AttributeValue::S(h.etag))),
        });
        let (actions, deadline) = self.guarded(scope, actions, deadline)?;
        let mut req = contracts::table::TransactWriteReq::untokenized(actions);
        req.client_request_token = Some(token()?);
        Table2pcCoordinator::publish_before(
            &PlatformTx(&self.0.router),
            &req,
            deadline,
            contracts::table::MAX_PLATFORM_ITEM_BYTES,
            |reservation| {
                let now = self.0.router.decision_clock.now_ms();
                if now == 0 || now >= deadline {
                    return Err(model::Error::Unauthorized);
                }
                effect(model::KvCommitDeadline {
                    operation: model::OperationId(u128::from_be_bytes(
                        reservation.id.transaction.0,
                    )),
                    before_ms: deadline,
                })
            },
        )
        .map_err(storage)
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
        use contracts::table::platform_specs::auth_resource_policies_spec;
        let db = self.db(scope, intent)?;
        let h = self.header(&db)?;
        let deadline = h.check_publication(lease, self.0.router.decision_clock.now_ms())?;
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
        self.publish_under_header(
            scope,
            &db,
            &h,
            deadline,
            Some(close.into_action(bucket).map_err(storage)?),
        )
    }

    // Replaying a receipt has no new owner vote. Reserve the observed
    // deployment and live authority together, just as for a policy close.
    fn publish_under_header(
        &self,
        scope: &Scope<'_>,
        db: &Db<'_>,
        h: &Header,
        deadline: u64,
        close: Option<Action>,
    ) -> Result<()> {
        use contracts::table::TransactWriteReq;
        let mut actions = vec![Action::ConditionCheck {
            table_id: db.id,
            key: db.key(&db.dep()),
            condition: db::condition("row_etag", Some(AttributeValue::S(h.etag.clone()))),
        }];
        actions.extend(close);
        // A signed lease may predate a renewal. Never extend authority beyond
        // the expiry on the exact header participating in this decision.
        let deadline = h
            .lease
            .as_ref()
            .map_or(deadline, |l| deadline.min(l.expires_at_ms));
        let (actions, deadline) = self.guarded(scope, actions, deadline)?;
        let mut req = TransactWriteReq::untokenized(actions);
        req.client_request_token = Some(token()?);
        Table2pcCoordinator::publish_before(
            &PlatformTx(&self.0.router),
            &req,
            deadline,
            contracts::table::MAX_PLATFORM_ITEM_BYTES,
            |_| Ok(()),
        )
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
        self.attempt(scope, lease, descriptor, owner)
            .map_err(|failure| match failure {
                PublicationFailure::FunctionRejected => storage("function publication rejected"),
                PublicationFailure::Denied | PublicationFailure::SecondBoundaryExpired => {
                    storage("publication authorization denied")
                }
                PublicationFailure::Unconfirmed(error) => error,
            })
    }

    pub(crate) fn attempt(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        descriptor: &Descriptor,
        owner: &dyn PublicationParticipant,
    ) -> Attempt<PhysicalId> {
        let intent = &descriptor.intent;
        let db = self.db(scope, intent)?;
        if scope.region != descriptor.region
            || descriptor.incarnation.as_str().trim().is_empty()
            || matches!(&intent.mutation, Mutation::Update(id) | Mutation::Delete(id) if id != &descriptor.incarnation)
        {
            return Err(storage("invalid publication scope or incarnation").into());
        }
        let mut h = self.header(&db)?;
        let function = intent.address.kind == stack::engine::ResourceKind::Function;
        let deadline = match h.check_publication(lease, self.0.router.decision_clock.now_ms()) {
            Err(StateError::LeaseLost { .. }) if function => {
                return Err(PublicationFailure::FunctionRejected);
            }
            result => result?,
        };
        let binding = digest(descriptor)?;
        if let Some(r) = self.receipt(&db, &h, scope.region, intent)? {
            if r.binding != binding || r.incarnation != descriptor.incarnation {
                if function {
                    return Err(PublicationFailure::FunctionRejected);
                }
                return Err(storage("publication descriptor conflict").into());
            }
            let current = self.header(&db)?;
            current.check_publication(lease, self.0.router.decision_clock.now_ms())?;
            if current.deployment != h.deployment {
                return Err(storage("deployment replaced").into());
            }
            if scope.guards.is_operator() {
                self.publish_under_header(scope, &db, &current, deadline, None)?;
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
            policy_revision: if intent.address.kind == stack::engine::ResourceKind::BucketPolicy {
                Some(scope.guards.resource_advance().map_err(storage)?.0)
            } else {
                None
            },
            intent: digest(&(scope.region, intent))?,
            incarnation: descriptor.incarnation.clone(),
            descriptor: Some(descriptor.clone()),
        };
        let actions = owner.actions(descriptor).map_err(storage)?;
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
                return Err(storage("invalid participant action").into());
            }
        }
        let second_boundary_only = scope.guards.sole_second_boundary_deadline(deadline);
        let (mut actions, deadline) = self.guarded(scope, actions, deadline)?;
        let publication_items =
            actions.len() + contracts::stack_rpc::mutation::PUBLICATION_REGISTRY_ITEMS;
        actions.push(db.write(
            receipt_key(intent, scope.region),
            Some(pack(&receipt)?),
            Some(if database_delete(intent) {
                db::condition(
                    "payload",
                    Some(AttributeValue::B(pending_drop(&h, scope.region, intent)?)),
                )
            } else {
                db::condition("pk", None)
            }),
        ));
        // Every registry writer rotates row_etag. The locked header CAS binds
        // the stored token, holder, deployment and expiry to this revision.
        let mut req = db.prepare(Some(previous.clone()), Some(&h), actions)?;
        debug_assert_eq!(req.items.len(), publication_items);
        req.client_request_token = Some(attempt.0);
        let mut voted = None;
        let mut denied = false;
        let mut second_boundary_expired = false;
        #[cfg(test)]
        super::tests::pause(super::tests::Stage::Publication);
        let result = Table2pcCoordinator::publish_before(
            &PlatformTx(&self.0.router),
            &req,
            deadline,
            contracts::table::MAX_PLATFORM_ITEM_BYTES,
            |reservation| {
                let p = Preparation {
                    descriptor: descriptor.clone(),
                    decision: reservation.id,
                    revision_digest: revision_digest.clone(),
                    transaction_digest: reservation.digest,
                };
                if let Err(error) = owner.prepare(voted.insert(p)) {
                    denied = intent.address.kind == stack::engine::ResourceKind::AutoIndex
                        && matches!(error, model::Error::Unauthorized);
                    return Err(error);
                }
                // The header, receipt and all epoch predicates are reserved.
                // A negative owner vote here is direct evidence of the cause.
                // The volume still checks validity under its writer lock.
                let now = self.0.router.decision_clock.now_ms();
                if now == 0 {
                    return Err(model::Error::outcome_unknown(
                        "publication clock unavailable",
                    ));
                }
                if now >= deadline {
                    denied = true;
                    second_boundary_expired =
                        second_boundary_only.is_some_and(|competing| now < competing);
                    return Err(model::Error::Unauthorized);
                }
                Ok(())
            },
        );
        if let Some(p) = voted {
            let evidence = p
                .projection_evidence(&MicroStoreTx2pcResolver(&self.0.router))
                .map_err(storage)?;
            let outcome = evidence
                .decision
                .ok_or_else(|| storage("publication decision unknown"))?;
            owner.finalize(&p, outcome).map_err(storage)?;
            // A rejected volume stamp, a failed predicate or an ambiguous
            // delivery alone never proves denial. Check for a racing publication
            // under the original deployment revision after all locks settle.
            if outcome == Outcome::Abort
                && denied
                && evidence.settled()
                && evidence.reservation.commit_before_ms == Some(deadline)
                && self.receipt(&db, &h, scope.region, intent)?.is_none()
                && {
                    let current = self.header(&db)?;
                    current.deployment == h.deployment
                        && current.etag == previous
                        && current.revision == h.revision
                        && current.lease == h.lease
                }
            {
                if second_boundary_expired
                    && (matches!(
                        intent.address.kind,
                        stack::engine::ResourceKind::IamPolicy
                            | stack::engine::ResourceKind::IamRole
                    ) || (intent.address.kind == stack::engine::ResourceKind::Table
                        && matches!(intent.mutation, Mutation::Create)
                        && !contracts::table::is_platform_table_name(intent.name.as_str())))
                {
                    return Err(PublicationFailure::SecondBoundaryExpired);
                }
                return Err(PublicationFailure::Denied);
            }
            if outcome != Outcome::Commit {
                if function && evidence.settled() {
                    return Err(PublicationFailure::FunctionRejected);
                }
                return Err(storage("publication aborted").into());
            }
        } else if function && matches!(result, Err(model::Error::Conflict(_))) {
            // A failed predicate before the owner vote cannot publish this
            // fresh bundle. Preserve unknown outcomes on ambiguous delivery.
            return Err(PublicationFailure::FunctionRejected);
        }
        result.map_err(storage)?;
        Ok(receipt.incarnation)
    }

    /// Missing, unavailable, unmatched and undecided evidence all keep the
    /// reservation fenced. Projection receives only an authoritative outcome.
    pub fn resolve(&self, p: &Preparation) -> Result<Outcome> {
        p.evidence(&MicroStoreTx2pcResolver(&self.0.router))
            .map_err(storage)?
            .decision
            .ok_or_else(|| storage("publication decision unknown"))
    }

    pub(crate) fn projection(&self, p: &Preparation) -> Result<Outcome> {
        p.projection_evidence(&MicroStoreTx2pcResolver(&self.0.router))
            .map_err(storage)?
            .decision
            .ok_or_else(|| storage("publication decision unknown"))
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
