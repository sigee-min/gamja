//! Real four-store votes plus a separate owner slot. No sleeps or wall-time races.
mod database;
mod queue;
use super::*;
use crate::{StackPublicationService, catalog::stack_deploy::Service};
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
    stack_rpc::{Lease, Operation, Request, Response, StackTarget},
};
use stack::{
    engine::{PhysicalId, ResourceAddr, ResourceKind, canonical_json_digest},
    publication::{
        Descriptor, Intent, Mutation, PendingPage, Preparation, PublicationParticipant, Scope,
    },
};
use transport::ext_rpc::stack::Handler;

#[cfg(test)]
fn principal() -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::StaticKey,
        arn: "arn:gamja:iam::acme:user/worker".into(),
        namespace: "acme".into(),
        userid: "worker".into(),
        auth_method: AuthMethod::SigV4,
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap()
}
fn scope(p: &Principal) -> Scope<'_> {
    Scope {
        principal: p.into(),
        region: "east",
        guards: contracts::stack_rpc::mutation::EpochGuards::new(None, None, None, None, u64::MAX)
            .unwrap(),
    }
}
// The fixture starts with both epoch rows absent. Each attempt models a
// mismatched preimage for exactly one authority while keeping the lease live.
fn stale_scopes(p: &Principal) -> [Scope<'_>; 2] {
    [(Some(1), None), (None, Some(1))].map(|(policy, resource)| Scope {
        guards: contracts::stack_rpc::mutation::EpochGuards::new(
            policy,
            resource,
            None,
            None,
            u64::MAX,
        )
        .unwrap(),
        ..scope(p)
    })
}
fn descriptor() -> Descriptor {
    Descriptor {
        intent: Intent {
            target: StackTarget::new("acme", "shop", "main"),
            address: ResourceAddr::new(ResourceKind::Table, "orders"),
            name: "orders".into(),
            mutation: Mutation::Create,
            operation_id: canonical_json_digest(&"journal").unwrap(),
            digest: canonical_json_digest(&"body + bindings").unwrap(),
        },
        region: "east".into(),
        incarnation: "orders/1".into(),
        owner_digest: [8; 32],
    }
}
fn guard_tables() -> [contracts::table::EnsurePlatformTableSpec; 4] {
    [
        platform_specs::auth_policies_spec(),
        platform_specs::auth_resource_policies_spec(),
        platform_specs::auth_sessions_spec(),
        platform_specs::shield_quarantine_spec(),
    ]
}
fn acquire(t: &MicroStoreTableRouter, holder: &str) -> Lease {
    acquire_for(t, holder, contracts::stack_rpc::LeaseIntent::Apply)
}
fn acquire_for(
    t: &MicroStoreTableRouter,
    holder: &str,
    intent: contracts::stack_rpc::LeaseIntent,
) -> Lease {
    for spec in guard_tables() {
        t.ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![spec] })
            .unwrap();
    }
    let Response::Lease(l) = Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: descriptor().intent.target,
            op: Operation::AcquireLease {
                intent,
                holder: holder.into(),
                manager: "cli".into(),
                takeover: true,
                ttl_ms: 60000,
                destroy: false,
            },
        })
        .unwrap()
    else {
        panic!("missing lease")
    };
    l
}
fn release(t: &MicroStoreTableRouter, lease: &Lease) -> bool {
    Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: descriptor().intent.target,
            op: Operation::ReleaseLease {
                lease: lease.clone(),
            },
        })
        .is_ok()
}

enum Fault {
    None,
    Transfer(Lease),
    Equality(Lease),
    VoteTime(Arc<std::sync::atomic::AtomicU64>, u64),
    CompetingCreate(Lease),
    Crash(bool),
}

struct Owner<'a> {
    tables: &'a MicroStoreTableRouter,
    ids: Vec<TableId>,
    fault: Fault,
}
fn condition(expected: Option<Vec<u8>>) -> ConditionExpr {
    let (expression, values) = match expected {
        Some(bytes) => (
            "staged = :image",
            BTreeMap::from([(":image".into(), AttributeValue::B(bytes))]),
        ),
        None => ("attribute_not_exists(pk)", BTreeMap::new()),
    };
    ConditionExpr {
        expression: expression.into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values,
    }
}

impl<'a> Owner<'a> {
    fn install(t: &'a MicroStoreTableRouter, fault: Fault) -> Result<Self> {
        let mut ids = vec![];
        for shard in 0..4 {
            let id = (1000..2000)
                .map(TableId)
                .find(|id| t.shard_for_table(*id).unwrap().shard_id == shard)
                .unwrap();
            t.create_table_with_id(&user_schema(id, &format!("owner_{shard}")))?;
            ids.push(id);
        }
        Ok(Self {
            tables: t,
            ids,
            fault,
        })
    }
    fn recover_votes(&self, r: &Reservation) -> Result<()> {
        // Four owner rows, registry header and receipt, plus one vote for
        // each distinct authorization preimage. Verify the entire multiset.
        let mut expected = self.ids.clone();
        let id = |name: &str| -> Result<_> {
            Ok(self
                .tables
                .get_table_schema_by_name(&TableName::parse(name)?)?
                .id)
        };
        expected.extend([id(platform_specs::STACK_REGISTRY_TABLE)?; 2]);
        assert_eq!(expected.len(), 6);
        for spec in guard_tables() {
            expected.push(id(&spec.name)?);
        }
        let mut actual: Vec<_> = r.participants.iter().map(|p| p.table).collect();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
        let mut cursor = DecisionCursor {
            bucket: r.id.bucket(),
            after: None,
        };
        assert_eq!(self.tables.recover_decisions(&mut cursor)?, expected.len());
        Ok(())
    }
    fn service(&self) -> StackPublicationService {
        StackPublicationService::new(Arc::new(self.tables.clone()))
    }
    fn read(&self, table_id: TableId, pk: &str) -> Result<Option<Item>> {
        Ok(self
            .tables
            .engine_for_table(table_id)?
            .engine()
            .get_settled_item(&GetItemReq {
                key: key(pk),
                table_id,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item)
    }
    fn visible(&self) -> Result<Option<AttributeValue>> {
        let Some(slot) = self.read(self.ids[0], "orders")? else {
            return Ok(None);
        };
        if slot.contains_key("staged") {
            return Err(Error::outcome_unknown("owner reserved"));
        }
        Ok(slot.get("val").cloned())
    }
    fn put(&self, row: Item, guard: ConditionExpr) -> Result<()> {
        self.tables
            .put_item(&PutItemReq {
                table_id: self.ids[0],
                item: row,
                condition: Some(guard),
                return_values: ReturnValues::None,
            })
            .map(drop)
    }
    fn check(&self, live: bool) -> Result<()> {
        assert_eq!(
            self.visible()?,
            live.then(|| AttributeValue::S("orders/1".into()))
        );
        for &id in &self.ids {
            assert_eq!(
                self.read(id, "effect")?,
                live.then(|| item("effect", "orders/1"))
            );
            let rt = self.tables.engine_for_table(id)?;
            let snap = rt.engine().store().snapshot()?;
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
                assert!(
                    snap.scan_prefix(&::table::keys::global_meta_key(prefix)?, None, 1)?
                        .entries
                        .is_empty()
                );
            }
        }
        assert!(self.pending(None, 1)?.entries.is_empty());
        Ok(())
    }
}

impl PublicationParticipant for Owner<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        if let Fault::Transfer(l) = &self.fault {
            assert!(release(self.tables, l));
            acquire(self.tables, "successor");
        }
        Ok(self
            .ids
            .iter()
            .map(|&table_id| TransactWriteAction::Put {
                table_id,
                item: item("effect", d.incarnation.as_str()),
                condition: Some(condition(None)),
            })
            .collect())
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        let row = Item::from([
            ("pk".into(), AttributeValue::S("orders".into())),
            (
                "staged".into(),
                AttributeValue::B(serde_json::to_vec(p).unwrap()),
            ),
        ]);
        self.put(row, condition(None))?;
        assert!(self.visible().is_err());
        assert!(self.put(item("orders", "racer"), condition(None)).is_err());
        assert!(self.service().resolve(p).is_err());
        assert!(
            self.service()
                .lookup(&scope(&principal()), &p.descriptor.intent)
                .is_err()
        );
        for &id in &self.ids {
            assert!(self.read(id, "effect").is_err());
        }
        match &self.fault {
            Fault::VoteTime(clock, now) => clock.store(*now, std::sync::atomic::Ordering::SeqCst),
            Fault::Equality(lease) => {
                assert!(!release(self.tables, lease));
                volume::transaction::DeadlineReceipt::set_test_clock(Arc::new(Fixed(
                    lease.expires_at_ms,
                )));
            }
            Fault::Crash(commit) => {
                if *commit {
                    let authority = MicroStoreTx2pcResolver(self.tables);
                    let r = record(authority.decision(&DecisionRequest::Lookup(p.decision))?);
                    assert_eq!(r.reservation.digest, p.transaction_digest);
                    let winner =
                        record(authority.decision(&decide(&r.reservation, Outcome::Commit))?);
                    assert_eq!(winner.decision, Some(Outcome::Commit));
                    assert!(winner.acknowledged.is_empty());
                }
                std::panic::panic_any(Crash);
            }
            _ => (),
        }
        Ok(())
    }
    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        if self.pending(None, 1)?.entries.first() != Some(p) {
            return Ok(());
        }
        let guard = condition(Some(serde_json::to_vec(p).unwrap()));
        match outcome {
            Outcome::Commit => self.put(item("orders", p.descriptor.incarnation.as_str()), guard),
            Outcome::Abort => self
                .tables
                .delete_item(&DeleteItemReq {
                    table_id: self.ids[0],
                    key: key("orders"),
                    condition: Some(guard),
                    return_values: ReturnValues::None,
                })
                .map(drop),
        }?;
        if let Fault::CompetingCreate(lease) = &self.fault {
            assert_eq!(outcome, Outcome::Abort);
            // The old vote has been discarded but its caller has not yet
            // checked the receipt. A separately authorized call wins the race.
            let other = Owner {
                tables: self.tables,
                ids: self.ids.clone(),
                fault: Fault::None,
            };
            other
                .service()
                .publish(&scope(&principal()), lease, &p.descriptor, &other)
                .unwrap();
        }
        Ok(())
    }
    fn pending(&self, _: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        assert!((1..=MAX_DECISION_PAGE).contains(&limit));
        let mut entries = vec![];
        if let Some(row) = self.read(self.ids[0], "orders")?
            && let Some(AttributeValue::B(bytes)) = row.get("staged")
        {
            entries.push(serde_json::from_slice(bytes).unwrap());
        }
        Ok(PendingPage {
            entries,
            next: None,
        })
    }
    fn released(&self, _: &Descriptor, _: DecisionId) -> Result<bool> {
        Ok(self.pending(None, 1)?.entries.is_empty())
    }
}
struct Fixed(u64);
impl model::time::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
struct Crash;

#[test]
fn only_an_explicit_expired_vote_and_settled_abort_prove_denial() -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    struct VoteClock(Arc<AtomicU64>);
    impl model::time::Clock for VoteClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    for (short_lease, offset) in [
        (false, Some(-1)),
        (false, Some(0)),
        (false, Some(1)),
        (true, Some(0)),
        (false, None),
    ] {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let lease = acquire(&t, "writer");
        let authorization = if short_lease {
            u64::MAX
        } else {
            lease.expires_at_ms - 1000
        };
        let deadline = authorization.min(lease.expires_at_ms);
        let clock = Arc::new(AtomicU64::new(model::time::now_ms()));
        t.decision_clock = Arc::new(VoteClock(clock.clone()));
        let now = offset.map_or(0, |delta| deadline.saturating_add_signed(delta));
        let owner = Owner::install(&t, Fault::VoteTime(clock, now))?;
        let svc = owner.service();
        let d = descriptor();
        let user = principal();
        let mut current = scope(&user);
        for (policy, credentials) in [(Some(1), None), (None, Some(1))] {
            current.guards =
                wire::EpochGuards::new(policy, None, credentials, None, authorization)?;
            let err = svc.attempt(&current, &lease, &d, &owner).unwrap_err();
            assert!(matches!(Error::from(err), Error::OutcomeUnknown(_)));
            owner.check(false)?;
        }
        current.guards = wire::EpochGuards::new(None, None, None, None, authorization)?;
        let result = svc.attempt(&current, &lease, &d, &owner);
        if offset == Some(-1) {
            assert_eq!(result.unwrap(), d.incarnation);
            // Discard the response and recover from the original receipt.
            assert_eq!(
                svc.lookup(&current, &d.intent).unwrap(),
                Some(d.incarnation.clone())
            );
            assert_eq!(
                svc.attempt(&current, &lease, &d, &owner).unwrap(),
                d.incarnation
            );
            owner.check(true)?;
        } else {
            let err = Error::from(result.unwrap_err());
            if now == 0 {
                assert!(matches!(err, Error::OutcomeUnknown(_)));
            } else {
                assert!(matches!(err, Error::Unauthorized), "{err:?}");
            }
            assert_eq!(svc.lookup(&current, &d.intent).unwrap(), None);
            owner.check(false)?;
        }
    }
    Ok(())
}

#[test]
fn competing_receipt_precludes_a_definite_expiry() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(&t, "writer");
    let owner = Owner::install(&t, Fault::CompetingCreate(lease.clone()))?;
    let svc = owner.service();
    let d = descriptor();
    let user = principal();
    let mut expired = scope(&user);
    expired.guards = wire::EpochGuards::new(None, None, None, None, 1)?;
    let err = svc.attempt(&expired, &lease, &d, &owner).unwrap_err();
    assert!(matches!(Error::from(err), Error::OutcomeUnknown(_)));
    assert_eq!(
        svc.lookup(&scope(&user), &d.intent).unwrap(),
        Some(d.incarnation)
    );
    owner.check(true)
}

#[test]
fn transfer_before_prepare_and_expiry_at_decision() -> Result<()> {
    for transfer in [true, false] {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let mut lease = acquire(&t, "old");
        let owner = Owner::install(
            &t,
            if transfer {
                Fault::Transfer(lease.clone())
            } else {
                Fault::Equality(lease.clone())
            },
        )?;
        lease.expires_at_ms = u64::MAX;
        let service = owner.service();
        let d = descriptor();
        let p = principal();
        let error = service.attempt(&scope(&p), &lease, &d, &owner).unwrap_err();
        assert!(matches!(Error::from(error), Error::OutcomeUnknown(_)));
        owner.check(false)?;
        assert_eq!(service.lookup(&scope(&p), &d.intent).unwrap(), None);
    }
    Ok(())
}

fn journal(t: &MicroStoreTableRouter, lease: &Lease, begin: bool) {
    use stack::engine::{DeletionPolicy, JournalEntry, Pending, PendingOp};
    let intent = descriptor().intent;
    let entry = if begin {
        JournalEntry::Pending(Pending {
            addr: intent.address,
            op: PendingOp::Create,
            physical: intent.name,
            desired_digest: intent.digest,
            desired: serde_json::Value::Null,
            operation_id: intent.operation_id,
            deletion: DeletionPolicy::Retain,
            deps: vec![],
            bindings: vec![],
        })
    } else {
        JournalEntry::Removed {
            addr: intent.address,
        }
    };
    Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: intent.target,
            op: Operation::Journal {
                lease: lease.clone(),
                entries: vec![entry],
            },
        })
        .unwrap();
}

fn interrupt(
    t: &MicroStoreTableRouter,
    commit: bool,
) -> Result<(Vec<TableId>, Preparation, Lease)> {
    let lease = acquire(t, "first");
    journal(t, &lease, true);
    let owner = Owner::install(t, Fault::Crash(commit))?;
    let service = owner.service();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        service.publish(&scope(&principal()), &lease, &descriptor(), &owner)
    }));
    assert!(failure.unwrap_err().is::<Crash>());
    let prep = owner.pending(None, 1)?.entries.remove(0);
    assert!(
        service
            .lookup(&scope(&principal()), &prep.descriptor.intent)
            .is_err()
    );
    assert!(!release(t, &lease));
    Ok((owner.ids, prep, lease))
}

fn recover(t: &MicroStoreTableRouter, state: (Vec<TableId>, Preparation, Lease)) -> Result<()> {
    let (ids, prep, lease) = state;
    let owner = Owner {
        tables: t,
        ids,
        fault: Fault::None,
    };
    let service = owner.service();
    let principal = principal();
    let scope = scope(&principal);
    let d = &prep.descriptor;
    assert_eq!(service.resolve(&prep).unwrap(), Outcome::Commit);
    let authority = MicroStoreTx2pcResolver(t);
    let lookup = DecisionRequest::Lookup(prep.decision);
    let r = record(authority.decision(&lookup)?);
    assert_eq!(
        authority.decision(&decide(&r.reservation, Outcome::Abort))?,
        DecisionReply::Rejected
    );
    owner.recover_votes(&r.reservation)?;
    assert!(record(authority.decision(&lookup)?).settled());
    assert!(owner.visible().is_err());
    assert!(release(t, &lease));
    let next = acquire(t, "successor");
    assert_eq!(
        service.lookup(&scope, &d.intent).unwrap(),
        Some(d.incarnation.clone())
    );
    assert!(!service.compact(&scope, &d.intent, &owner).unwrap());
    assert_eq!(service.reconcile(&owner, &mut None).unwrap(), 1);
    assert_eq!(service.reconcile(&owner, &mut None).unwrap(), 0);
    owner.check(true)?;
    assert!(!service.compact(&scope, &d.intent, &owner).unwrap());
    journal(t, &next, false);
    let mut tampered = prep.clone();
    tampered.descriptor.incarnation = "orders/2".into();
    assert!(service.resolve(&tampered).is_err());
    assert!(service.compact(&scope, &d.intent, &owner).unwrap());
    assert!(!service.compact(&scope, &d.intent, &owner).unwrap());
    assert!(service.publish(&scope, &lease, d, &owner).is_err());
    assert_eq!(
        service.publish(&scope, &next, d, &owner).unwrap(),
        d.incarnation
    );
    let mut wrong = d.clone();
    wrong.intent.digest = canonical_json_digest(&"changed").unwrap();
    assert!(service.publish(&scope, &next, &wrong, &owner).is_err());
    assert!(service.lookup(&scope, &wrong.intent).is_err());
    let mut wrong = d.clone();
    wrong.intent.target.account = "other".into();
    assert!(service.lookup(&scope, &wrong.intent).is_err());
    let other = Scope {
        principal: (&principal).into(),
        region: "west",
        guards: contracts::stack_rpc::mutation::EpochGuards::new(None, None, None, None, u64::MAX)
            .unwrap(),
    };
    assert!(service.publish(&other, &next, d, &owner).is_err());
    assert_eq!(service.lookup(&other, &d.intent).unwrap(), None);
    // An ordinary replacement cannot acquire the first operation's receipt.
    owner.put(
        item("orders", "orders/2"),
        ConditionExpr {
            expression: "val = :old".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":old".into(),
                AttributeValue::S("orders/1".into()),
            )]),
        },
    )?;
    let mut replacement = d.clone();
    replacement.incarnation = PhysicalId::from("orders/2");
    assert!(
        service
            .publish(&scope, &next, &replacement, &owner)
            .is_err()
    );
    owner.finalize(&prep, Outcome::Commit)?;
    assert_eq!(owner.visible()?, Some(AttributeValue::S("orders/2".into())));
    assert_eq!(
        service.lookup(&scope, &d.intent).unwrap(),
        Some(d.incarnation.clone())
    );
    Ok(())
}

#[test]
fn after_decision_promote_before_ack() -> Result<()> {
    with_promotion(
        |before| interrupt(before, true),
        |old, state| {
            let service = StackPublicationService::new(Arc::new(old.clone()));
            assert!(service.resolve(&state.1).is_err());
            Ok(state)
        },
        recover,
    )
}

#[test]
fn after_decision_restart_before_ack() -> Result<()> {
    let dir = TempDir::new()?;
    let state = {
        let node = Node::open(dir.path())?;
        interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), true)?
    };
    let node = Node::open(dir.path())?;
    recover(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state)
}

#[test]
fn undecided_survives_restart_until_abort_cas() -> Result<()> {
    let dir = TempDir::new()?;
    let (ids, prep, lease) = {
        let node = Node::open(dir.path())?;
        interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), false)?
    };
    let node = Node::open(dir.path())?;
    let live = node.tables(Arc::new(EmbeddedTableIdCatalog));
    // Only orphan recovery runs at the simulated end of time.
    let mut t = live.clone();
    t.decision_clock = Arc::new(Fixed(u64::MAX));
    let owner = Owner {
        tables: &t,
        ids,
        fault: Fault::None,
    };
    let svc = owner.service();
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    assert!(owner.visible().is_err());
    assert!(
        svc.lookup(&scope(&principal()), &prep.descriptor.intent)
            .is_err()
    );
    let authority = MicroStoreTx2pcResolver(&t);
    let lookup = DecisionRequest::Lookup(prep.decision);
    let r = record(authority.decision(&lookup)?);
    owner.recover_votes(&r.reservation)?;
    assert_eq!(
        authority.decision(&decide(&r.reservation, Outcome::Commit))?,
        DecisionReply::Rejected
    );
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
    owner.check(false)?;
    assert_eq!(
        svc.lookup(&scope(&principal()), &prep.descriptor.intent)
            .unwrap(),
        None
    );
    assert!(release(&live, &lease));
    let next = acquire(&live, "other");
    let svc = StackPublicationService::new(Arc::new(live));
    assert_eq!(
        svc.publish(&scope(&principal()), &next, &prep.descriptor, &owner)
            .unwrap(),
        prep.descriptor.incarnation
    );
    owner.check(true)
}

use contracts::stack_rpc::mutation as wire;

fn evaluation(lease: &Lease, kind: wire::Kind) -> wire::Evaluated {
    let i = descriptor().intent;
    wire::Evaluated {
        session: contracts::stack_rpc::publication::SigningSession::verified("fixture-key")
            .unwrap(),
        account: i.target.account.clone(),
        arn: principal().arn().into(),
        userid: "worker".into(),
        region: "east".into(),
        context: wire::MutationContext {
            target: i.target,
            lease: lease.clone(),
            kind,
            logical: "orders".into(),
            name: "orders".into(),
            action: wire::Action::Create,
            expected_revision: None,
            operation_id: i.operation_id.0,
            dependencies: BTreeMap::new(),
            payload: [1; 32],
        },
        guards: scope(&principal()).guards,
    }
}
fn forwarded_intent(lease: &Lease, kind: wire::Kind, mut intent: Intent) -> Result<Intent> {
    intent.digest = stack::engine::Digest(model::hex::encode(
        &evaluation(lease, kind).context.intent_digest()?,
    ));
    Ok(intent)
}
fn forward(
    t: &MicroStoreTableRouter,
    evaluation: wire::Evaluated,
    effect: wire::Effect,
) -> Result<wire::ServiceReply> {
    forward_on(t, evaluation, effect, rdb_engine(t), None)
}
fn forward_on(
    t: &MicroStoreTableRouter,
    mut evaluation: wire::Evaluated,
    effect: wire::Effect,
    rdb: Arc<rdb::RdbEngine>,
    before_drop_step: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
) -> Result<wire::ServiceReply> {
    use pki::PeerRole;
    // Keep private registry operations on the original lease. Only the service
    // RPC carries an opaque envelope, as in the signed registry fixture.
    let c = &mut evaluation.context;
    c.lease.token = contracts::stack_rpc::publication::Publication {
        session: evaluation.session,
        account: &evaluation.account,
        arn: &evaluation.arn,
        userid: &evaluation.userid,
        region: &evaluation.region,
        target: &c.target,
        destroy: false,
    }
    .issue(&c.lease, "fixture-ciphertext")?;
    let role = match evaluation.context.kind {
        wire::Kind::Bucket
        | wire::Kind::BucketPolicy
        | wire::Kind::Trigger
        | wire::Kind::AutoIndex => PeerRole::GatewayS3,
        wire::Kind::IamPolicy | wire::Kind::IamRole => PeerRole::Console,
        wire::Kind::Function | wire::Kind::FunctionCode | wire::Kind::EventSourceMapping => {
            PeerRole::GatewayFunction
        }
        wire::Kind::KvCluster => PeerRole::GatewayKvstore,
        wire::Kind::RdbDatabase | wire::Kind::RdbRole => PeerRole::GatewayRdb,
        wire::Kind::Table => PeerRole::GatewayTable,
        wire::Kind::Queue => PeerRole::GatewaySqs,
    };
    let tables = Arc::new(t.clone());
    let catalog = bucket::catalog(t)?;
    let queues = queue::engine(t);
    let services = decision_services(tables.clone())
        .with_catalog(transport::CatalogServices::new(catalog.clone()))
        .with_extension(&sqs::SqsRpcExtension::new(queues.clone()))?
        .with_publications(Arc::new(crate::catalog::stack_deploy::Owners {
            catalog,
            queues,
            rdb,
            before_drop_step,
            registry: StackPublicationService::new(tables),
        }));
    let (pool, _server, _) = rpc_services(role, services)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(pool.publish_stack_resource(&wire::ServiceCall { evaluation, effect }))
}
fn recover_create(t: &MicroStoreTableRouter, mut e: wire::Evaluated) -> Result<wire::ServiceReply> {
    e.context.action = wire::Action::Recover;
    forward(t, e, wire::Effect::Recover)
}

#[test]
fn existing_service_recovery_routes_stay_read_only() -> Result<()> {
    use wire::{Kind, ServiceReply};
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = &node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(t, "existing");
    for (kind, service, permission) in [
        (Kind::Bucket, "s3", "s3:GetBucketLocation"),
        (Kind::BucketPolicy, "s3", "s3:GetBucketPolicy"),
        (Kind::Table, "dynamodb", "dynamodb:DescribeTable"),
        (Kind::Queue, "sqs", "sqs:GetQueueAttributes"),
    ] {
        let mut e = evaluation(&lease, kind);
        if kind == Kind::BucketPolicy {
            e.context
                .dependencies
                .insert("bucket".into(), "10:1".into());
        }
        let digest = e.context.intent_digest()?;
        e.context.action = wire::Action::Recover;
        assert_eq!(e.context.intent_digest()?, digest);
        assert_eq!(e.context.service().sigv4_name(), service);
        assert_eq!(e.context.permission()?, permission);
        assert!(matches!(
            forward(t, e, wire::Effect::Recover)?,
            ServiceReply::Missing
        ));
    }
    Ok(())
}

#[test]
fn cluster_receipt_survives_promotion_and_rejects_stale_attempts() -> Result<()> {
    use wire::{Effect, Kind, ServiceReply};
    let body = br#"{"cluster_id":"orders","tls_enabled":true}"#;
    let create = |lease: &Lease| {
        let mut e = evaluation(lease, Kind::KvCluster);
        e.context.payload = model::ChunkId::from_bytes(body).0;
        e
    };
    with_promotion(
        |t| {
            let old = acquire(t, "admitted");
            t.ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![platform_specs::kvstore_clusters_spec()],
            })?;
            let stale = create(&old);
            assert!(release(t, &old));
            let lease = acquire(t, "current");
            assert!(forward(t, stale, Effect::KvCluster(body.to_vec())).is_err());
            assert!(matches!(
                recover_create(t, create(&lease))?,
                ServiceReply::Missing
            ));
            let ServiceReply::Published(id) =
                forward(t, create(&lease), Effect::KvCluster(body.to_vec()))?
            else {
                panic!("missing KV receipt")
            };
            Ok((lease, id))
        },
        |t, state| {
            assert!(recover_create(t, create(&state.0)).is_err());
            Ok(state)
        },
        |t, (lease, id)| {
            assert!(release(t, &lease));
            let next = acquire(t, "takeover");
            let mut conflict = create(&next);
            conflict.context.payload = [2; 32];
            assert!(recover_create(t, conflict).is_err());
            assert!(
                matches!(recover_create(t,create(&next))?,ServiceReply::Recovered{incarnation,revision:1,..} if incarnation==id)
            );
            assert!(
                matches!(forward(t,create(&next),Effect::KvCluster(body.to_vec()))?,ServiceReply::Published(existing) if existing==id)
            );
            Ok(())
        },
    )
}

#[test]
fn enrolled_auto_index_rejects_writes_without_touching_any_shard() -> Result<()> {
    use wire::{Action, Effect, Kind, ServiceReply};
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let local = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(&local, "existing");
    let enrolled = local.with_table_id_authority(Arc::new(UnreachableTableIdAuthority));
    let req: contracts::auto_rag::PutBucketAutoIndexReq =
        serde_json::from_str(r#"{"bucket":"orders","enabled":true}"#).unwrap();
    let request = || {
        let mut e = evaluation(&lease, Kind::AutoIndex);
        e.context
            .dependencies
            .insert("bucket".into(), "10:1".into());
        e.context
            .dependencies
            .insert("bucketGeneration".into(), "1".into());
        e.context.payload = model::ChunkId::from_bytes(&serde_json::to_vec(&req).unwrap()).0;
        e
    };
    assert!(matches!(
        recover_create(&enrolled, request())?,
        ServiceReply::Missing
    ));
    let generations = || {
        enrolled
            .router
            .shards()
            .iter()
            .map(|s| s.pool().raw_store().generation())
            .collect::<Result<Vec<_>>>()
    };
    let before = generations()?;
    assert!(before.len() >= 4);
    for action in [
        Action::Create,
        Action::Update("10:1".into()),
        Action::Delete("10:1".into()),
    ] {
        let mut call = request();
        let effect = if matches!(action, Action::Delete(_)) {
            call.context.payload = model::ChunkId::from_bytes(b"").0;
            Effect::Delete
        } else {
            Effect::AutoIndex(Box::new(req.clone()))
        };
        call.context.expected_revision = (action != Action::Create).then_some(1);
        call.context.action = action;
        assert!(
            matches!(forward(&enrolled, call, effect),Err(ref err) if contracts::auto_rag::is_auto_index_unsupported_topology(err))
        );
        assert_eq!(generations()?, before);
    }
    assert!(matches!(
        recover_create(&enrolled, request())?,
        ServiceReply::Missing
    ));
    assert_eq!(generations()?, before);
    Ok(())
}

const EXECUTION: &str = "arn:gamja:iam::acme:role/execution";

const ZIP_DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const OTHER_DIGEST: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn function_call(lease: &Lease) -> wire::Evaluated {
    let mut e = evaluation(lease, wire::Kind::Function);
    e.context
        .dependencies
        .insert("CodeSha256".into(), ZIP_DIGEST.into());
    e.context
        .dependencies
        .insert(EXECUTION.into(), format!("{EXECUTION}/1"));
    e
}

fn publish_function_create(t: &MicroStoreTableRouter) -> Result<Lease> {
    use contracts::stack_rpc::function::{Projection, Row};
    let lease = acquire(t, "writer");
    t.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![platform_specs::function_functions_spec()],
    })?;
    let create = || {
        wire::Effect::Function(Box::new(Projection {
            instance: "original".into(),
            previous_etag: None,
            cleanup: None,
            children: vec![],
            next: Some(Row {
                etag: "first".into(),
                revision: "revision".into(),
                payload: serde_json::json!({
                    "namespace":"acme","name":"orders","settings":{"role_arn":EXECUTION},
                    "instance_id":"original","revision_id":"revision",
                    "code":{"blob_key":"code/acme/orders/revision","sha256_base64":ZIP_DIGEST}
                })
                .to_string(),
            }),
        }))
    };
    assert!(forward(t, function_call(&lease), create()).is_err());
    assert!(matches!(
        recover_create(t, function_call(&lease))?,
        wire::ServiceReply::Missing
    ));
    t.put_item(&PutItemReq {
        table_id: t
            .get_table_schema_by_name(&TableName::parse(
                &platform_specs::auth_policies_spec().name,
            )?)?
            .id,
        item: [
            ("pk".into(), AttributeValue::S("ns:acme".into())),
            ("sk".into(), AttributeValue::S("role/execution".into())),
            (
                "stack_owner".into(),
                AttributeValue::S(format!("{EXECUTION}/1")),
            ),
        ]
        .into(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let mut wrong = function_call(&lease);
    wrong
        .context
        .dependencies
        .insert("CodeSha256".into(), OTHER_DIGEST.into());
    assert!(forward(t, wrong, create()).is_err());
    for stale in stale_scopes(&principal()) {
        let mut revoked = function_call(&lease);
        revoked.guards = stale.guards;
        assert!(matches!(
            forward(t, revoked, create()),
            Err(model::Error::Conflict(_))
        ));
        assert!(matches!(
            recover_create(t, function_call(&lease))?,
            wire::ServiceReply::Missing
        ));
    }
    let stale = function_call(&lease);
    assert!(release(t, &lease));
    let next = acquire(t, "fresh");
    assert!(forward(t, stale, create()).is_err());
    assert!(matches!(
        recover_create(t, function_call(&next))?,
        wire::ServiceReply::Missing
    ));
    assert!(
        matches!(forward(t,function_call(&next),create())?,wire::ServiceReply::Published(id) if id=="original")
    );
    Ok(next)
}

fn recover_function(t: &MicroStoreTableRouter, lease: Lease) -> Result<()> {
    assert!(release(t, &lease));
    let next = acquire(t, "takeover");
    assert!(recover_create(t, function_call(&lease)).is_err());
    let mut changed = function_call(&next);
    changed
        .context
        .dependencies
        .insert("CodeSha256".into(), OTHER_DIGEST.into());
    assert!(recover_create(t, changed).is_err());
    let mut mismatch = function_call(&next);
    mismatch.context.payload = [2; 32];
    assert!(recover_create(t, mismatch).is_err());
    assert!(
        matches!(recover_create(t,function_call(&next))?,wire::ServiceReply::RecoveredFunction{incarnation,revision_id,arn,code_sha256:Some(pin)} if pin==ZIP_DIGEST && incarnation=="original" && revision_id=="revision" && arn=="arn:gamja:function:east:acme:function:orders")
    );
    Ok(())
}

#[test]
fn function_code_receipt_binds_source_revision_and_digest_across_takeover() -> Result<()> {
    use contracts::stack_rpc::function::{Projection, Row};
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = &node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = publish_function_create(t)?;
    let versions = platform_specs::function_versions_spec();
    t.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![versions.clone()],
    })?;
    let call = |lease: &Lease| {
        let mut e = function_call(lease);
        let c = &mut e.context;
        c.kind = wire::Kind::FunctionCode;
        c.action = wire::Action::Update("original".into());
        c.operation_id = "ac".repeat(32);
        c.dependencies
            .insert("RevisionId".into(), "revision".into());
        c.dependencies
            .insert("CodeSha256".into(), OTHER_DIGEST.into());
        c.payload = model::ChunkId::from_bytes(
            br#"{"S3Bucket":"deploy","S3Key":"release.zip","RevisionId":"revision"}"#,
        )
        .0;
        e
    };
    let update = || {
        wire::Effect::Function(Box::new(Projection {
            instance: "original".into(),
            previous_etag: Some("first".into()),
            children: vec![],
            next: Some(Row {
                revision: "updated".into(),
                etag: "second".into(),
                payload: serde_json::json!({
                    "namespace":"acme","name":"orders","settings":{"role_arn":EXECUTION},
                    "instance_id":"original","revision_id":"updated",
                    "code":{"blob_key":"code/acme/orders/updated","sha256_base64":OTHER_DIGEST}
                })
                .to_string(),
            }),
            cleanup: Some(Row {
                revision: "updated".into(),
                etag: "cleanup".into(),
                payload: serde_json::json!({
                    "id":"updated","namespace":"acme","function_name":"orders",
                    "deleted_blob_keys":["code/acme/orders/revision"],"versions":[]
                })
                .to_string(),
            }),
        }))
    };
    let inspect = |e| forward(t, e, wire::Effect::InspectReceipt);
    let old = call(&lease);
    assert!(matches!(
        inspect(call(&lease))?,
        wire::ServiceReply::Missing
    ));
    assert!(release(t, &lease));
    let next = acquire(t, "takeover");
    assert!(matches!(
        forward(t, old, update()),
        Err(model::Error::Unauthorized)
    ));
    let table = t
        .get_table_schema_by_name(&TableName::parse(&versions.name)?)?
        .id;
    assert_eq!(t.table_metrics(table)?.item_count, 0);
    assert!(matches!(inspect(call(&next))?, wire::ServiceReply::Missing));
    // Drop the reply, then use only the receipt to confirm this exact update.
    drop(forward(t, call(&next), update())?);
    let mut source = call(&next);
    source.context.payload = [3; 32];
    assert!(inspect(source).is_err());
    for (key, value) in [("RevisionId", "updated"), ("CodeSha256", ZIP_DIGEST)] {
        let mut changed = call(&next);
        changed
            .context
            .dependencies
            .insert(key.into(), value.into());
        assert!(inspect(changed).is_err());
    }
    assert!(matches!(inspect(call(&next))?, wire::ServiceReply::Published(id) if id=="original"));
    assert_eq!(t.table_metrics(table)?.item_count, 1);
    Ok(())
}

#[test]
fn function_parent_cas_fences_stale_updates_and_cleanup() -> Result<()> {
    use contracts::stack_rpc::function::{Projection, Row};
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = &node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = publish_function_create(t)?;
    let versions = platform_specs::function_versions_spec();
    t.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![versions.clone()],
    })?;
    let count = |name: &str| -> Result<_> {
        let id = t.get_table_schema_by_name(&TableName::parse(name)?)?.id;
        Ok(t.table_metrics(id)?.item_count)
    };
    let parent = platform_specs::function_functions_spec();
    for (op, delete, etag, rev, success) in [
        (1, false, "wrong", "revision", false),
        (2, false, "first", "revision", true),
        (3, true, "first", "updated", false),
        (4, true, "second", "revision", false),
        (5, true, "second", "updated", true),
    ] {
        let call = || {
            let mut e = function_call(&lease);
            e.context.dependencies.remove("CodeSha256");
            e.context.operation_id = format!("{op:064x}");
            e.context.action = if delete {
                e.context.dependencies.clear();
                wire::Action::Delete("original".into())
            } else {
                wire::Action::Update("original".into())
            };
            e.context
                .dependencies
                .insert("RevisionId".into(), rev.into());
            e
        };
        let effect=wire::Effect::Function(Box::new(Projection{
            previous_etag:Some(etag.into()),instance:"original".into(),children:vec![],
            next:(!delete).then(||Row{etag:"second".into(),revision:"updated".into(),payload:serde_json::json!({
                "namespace":"acme","name":"orders","settings":{"role_arn":EXECUTION},"instance_id":"original","revision_id":"updated"
            }).to_string()}),
            cleanup:delete.then(||Row{etag:"cleanup".into(),revision:"purge".into(),payload:serde_json::json!({
                "id":"purge","namespace":"acme","function_name":"orders","deleted_instance_id":"original","deleted_invocation_partition":"acme/orders/original","deleted_blob_keys":[],"versions":[]
            }).to_string()}),
        }));
        let result = forward(t, call(), effect);
        let receipt = forward(t, call(), wire::Effect::InspectReceipt)?;
        if success {
            assert!(matches!(result?,wire::ServiceReply::Published(id) if id=="original"));
            assert!(matches!(receipt,wire::ServiceReply::Published(id) if id=="original"));
        } else {
            assert!(result.is_err());
            assert!(matches!(receipt, wire::ServiceReply::Missing));
        }
        assert_eq!(count(&parent.name)?, u64::from(!(success && delete)));
        assert_eq!(count(&versions.name)?, u64::from(success && delete));
    }
    assert!(recover_create(t, function_call(&lease)).is_err());
    // Acknowledge the committed cleanup exactly as the Function reaper does.
    t.delete_item(&contracts::table::DeleteItemReq {
        table_id: t
            .get_table_schema_by_name(&TableName::parse(&versions.name)?)?
            .id,
        key: contracts::stack_rpc::function::key("cleanup", "purge"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(count(&versions.name)?, 0);
    assert_eq!(count(&parent.name)?, 0);
    table_ddl::zero_extents(&node);
    Ok(())
}

#[test]
fn function_receipt_survives_promotion() -> Result<()> {
    with_promotion(
        publish_function_create,
        |t, lease| {
            assert!(recover_create(t, function_call(&lease)).is_err());
            Ok(lease)
        },
        recover_function,
    )
}

#[test]
fn function_receipt_survives_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let lease = {
        let node = Node::open(dir.path())?;
        publish_function_create(&node.tables(Arc::new(EmbeddedTableIdCatalog)))?
    };
    let node = Node::open(dir.path())?;
    recover_function(&node.tables(Arc::new(EmbeddedTableIdCatalog)), lease)
}

fn publish_iam_create(t: &MicroStoreTableRouter, kind: wire::Kind) -> Result<(Lease, String)> {
    let lease = acquire(t, "writer");
    let e = evaluation(&lease, kind);
    let id = t
        .get_table_schema_by_name(&TableName::parse(
            platform_specs::auth_policies_spec().name.as_str(),
        )?)?
        .id;
    let counts = br#"{"policies":0,"roles":0}"#;
    let rev = model::ChunkId::from_bytes(counts).0;
    let role = kind == wire::Kind::IamRole;
    let entity = if role {
        serde_json::json!({"name":"orders","namespace":"acme","attached_policies":[],"permission_boundary":null})
    } else {
        serde_json::json!({"name":"orders","namespace":"acme","version":1})
    };
    let projection = || {
        let counts = serde_json::json!({"policies":u64::from(!role),"roles":u64::from(role)});
        wire::Effect::Iam(
            serde_json::from_value(serde_json::json!({
                "counts":{"previous":rev,"value":serde_json::to_vec(&counts).unwrap()},
                "entity":{"previous":null,"value":serde_json::to_vec(&entity).unwrap()}
            }))
            .unwrap(),
        )
    };
    // A failed quota preimage leaves neither an entity nor a receipt.
    assert!(forward(t, e, projection()).is_err());
    assert!(matches!(
        recover_create(t, evaluation(&lease, kind))?,
        wire::ServiceReply::Missing
    ));
    t.put_item(&PutItemReq {
        table_id: id,
        item: [
            ("pk".into(), AttributeValue::S("ns:acme".into())),
            ("sk".into(), AttributeValue::S("meta/counts".into())),
            ("rev".into(), AttributeValue::B(rev.to_vec())),
            ("val".into(), AttributeValue::B(counts.to_vec())),
        ]
        .into(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let wire::ServiceReply::Published(owner) = forward(t, evaluation(&lease, kind), projection())?
    else {
        panic!("missing IAM publication")
    };
    Ok((lease, owner))
}

fn plan_snapshot(t: &MicroStoreTableRouter, table: &str) -> Result<(Vec<Item>, Vec<Item>)> {
    use contracts::table::ScanReq;
    let scan = |name: &str| -> Result<_> {
        let page = t.scan(&ScanReq {
            table_id: t.get_table_schema_by_name(&TableName::parse(name)?)?.id,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            segment: 0,
            total_segments: 1,
            limit: 100,
            exclusive_start_key: None,
        })?;
        assert!(page.last_evaluated_key.is_none());
        Ok(page.items)
    };
    Ok((scan(platform_specs::STACK_REGISTRY_TABLE)?, scan(table)?))
}

fn plan_owners(t: &MicroStoreTableRouter) -> Result<crate::catalog::stack_deploy::Owners> {
    Ok(crate::catalog::stack_deploy::Owners {
        catalog: bucket::catalog(t)?,
        queues: queue::engine(t),
        rdb: rdb_engine(t),
        before_drop_step: None,
        registry: StackPublicationService::new(Arc::new(t.clone())),
    })
}
fn plan_read<C>(
    lease: &Lease,
    kind: wire::Kind,
    context: impl FnOnce(wire::MutationContext) -> C,
) -> Result<wire::Evaluated<C>> {
    use contracts::stack_rpc::publication::Publication;
    let mut e = evaluation(lease, kind);

    e.context.lease.token = Publication {
        session: e.session,
        account: &e.account,
        arn: &e.arn,
        userid: &e.userid,
        region: &e.region,
        target: &e.context.target,
        destroy: false,
    }
    .issue(lease, "fixture-ciphertext")?;
    Ok(wire::Evaluated {
        session: e.session,
        account: e.account,
        arn: e.arn,
        userid: e.userid,
        region: e.region,
        guards: wire::EpochGuards::new(Some(1), None, None, None, u64::MAX)?,

        context: context(e.context),
    })
}

#[test]
fn function_plan_observes_only_live_inventory_under_a_bound_lease() -> Result<()> {
    use contracts::stack_rpc::{LeaseIntent, function::Observe};
    use stack::engine::{DeletionPolicy, JournalEntry};
    use wire::ServiceOwner;
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = &node.tables(Arc::new(EmbeddedTableIdCatalog));
    let writer = publish_function_create(t)?;
    let intent = descriptor().intent;
    Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: intent.target,
            op: Operation::Journal {
                lease: writer.clone(),
                entries: vec![JournalEntry::Committed {
                    addr: ResourceAddr::new(ResourceKind::Function, "orders"),
                    physical: intent.name,
                    id: PhysicalId("original".into()),
                    digest: intent.digest,
                    context: serde_json::Value::Null,
                    adopted: false,
                    deletion: DeletionPolicy::Retain,
                    deps: vec![],
                    bindings: vec![],
                }],
            },
        })
        .unwrap();
    assert!(release(t, &writer));
    let lease = acquire_for(t, "planner", LeaseIntent::Observe);
    let svc = plan_owners(t)?;
    let read = || {
        plan_read(&lease, wire::Kind::Function, |c| Observe {
            target: c.target,
            logical: c.logical,
            name: c.name,
            lease: c.lease,
        })
    };
    let snapshot = || plan_snapshot(t, &platform_specs::function_functions_spec().name);
    let before = snapshot()?;
    for _ in 0..2 {
        let row = svc.observe_function(read()?)?.unwrap();
        assert_eq!(row.instance_id, "original");
        assert_eq!(row.revision_id, "revision");
    }
    let mut other = read()?;
    other.context.logical = "other".into();
    assert!(matches!(
        svc.observe_function(other),
        Err(Error::Conflict(_))
    ));
    let mut missing = read()?;
    missing.context.name = "absent".into();
    assert!(svc.observe_function(missing)?.is_none());
    let mut stale = read()?;
    stale.session = contracts::stack_rpc::publication::SigningSession::verified("other")?;
    assert!(svc.observe_function(stale).is_err());
    assert!(forward(t, function_call(&lease), wire::Effect::InspectReceipt).is_err());
    assert_eq!(snapshot()?, before);
    assert!(release(t, &lease));
    assert!(svc.observe_function(read()?).is_err());
    Ok(())
}

fn observe_iam_plan(t: &MicroStoreTableRouter, kind: wire::Kind, owner: &str) -> Result<()> {
    use contracts::stack_rpc::{LeaseIntent, iam::Observe};
    use wire::ServiceOwner;
    let lease = acquire_for(t, "planner", LeaseIntent::Observe);
    let svc = plan_owners(t)?;
    let read = || {
        plan_read(&lease, kind, |c| Observe {
            target: c.target,
            kind,
            name: c.name,
            lease: c.lease,
        })
    };
    let snapshot = || plan_snapshot(t, &platform_specs::auth_policies_spec().name);
    let before = snapshot()?;
    let live = svc.observe_iam(read()?)?.unwrap();
    assert_eq!(live.incarnation.as_deref(), Some(owner));
    assert_eq!(live.revision, 1);
    let mut other = read()?;
    other.context.name = "missing".into();
    assert!(svc.observe_iam(other)?.is_none());
    let mut stale = read()?;
    stale.session = contracts::stack_rpc::publication::SigningSession::verified("different")?;
    assert!(svc.observe_iam(stale).is_err());
    assert!(forward(t, evaluation(&lease, kind), wire::Effect::InspectReceipt).is_err());
    assert_eq!(snapshot()?, before);
    assert!(release(t, &lease));
    assert!(svc.observe_iam(read()?).is_err());
    Ok(())
}

fn recover_iam(
    t: &MicroStoreTableRouter,
    kind: wire::Kind,
    (lease, owner): (Lease, String),
) -> Result<()> {
    assert!(release(t, &lease));
    observe_iam_plan(t, kind, &owner)?;
    let next = acquire(t, "replacement");
    assert!(recover_create(t, evaluation(&lease, kind)).is_err());
    let fresh = || {
        let mut e = evaluation(&next, kind);
        e.guards = wire::EpochGuards::new(Some(1), None, None, None, u64::MAX).unwrap();
        e
    };
    assert!(
        matches!(recover_create(t,fresh())?,wire::ServiceReply::Recovered{incarnation,revision:1,binding:wire::LiveBinding::Iam{arn}} if incarnation==owner && owner==format!("{arn}/1"))
    );
    let mut other = fresh();
    other.context.payload = [2; 32];
    assert!(recover_create(t, other).is_err());
    assert!(
        matches!(forward(t,fresh(),wire::Effect::InspectReceipt)?,wire::ServiceReply::Published(id) if id==owner)
    );
    Ok(())
}

#[test]
fn iam_role_receipt_survives_promotion() -> Result<()> {
    let kind = wire::Kind::IamRole;
    with_promotion(
        |t| publish_iam_create(t, kind),
        |t, state| {
            assert!(recover_create(t, evaluation(&state.0, kind)).is_err());
            Ok(state)
        },
        |t, state| recover_iam(t, kind, state),
    )
}

#[test]
fn iam_policy_receipt_survives_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let kind = wire::Kind::IamPolicy;
    let state = {
        let node = Node::open(dir.path())?;
        publish_iam_create(&node.tables(Arc::new(EmbeddedTableIdCatalog)), kind)?
    };
    let node = Node::open(dir.path())?;
    recover_iam(&node.tables(Arc::new(EmbeddedTableIdCatalog)), kind, state)
}

mod bucket;
mod table_ddl {
    use super::*;
    use contracts::table::{
        StreamSpecification, StreamViewType, TableIdAuthorityPort, TableSchemaUpdate,
        ddl_publication::{Change, Plan},
    };
    use stack::publication::table::{DirectTables, descriptor as bind};

    fn empty(t: &MicroStoreTableRouter, id: TableId) -> Result<()> {
        use ::table::keys::{global_meta_key, table_prefix};
        assert!(!t.router.is_key_pinned(&id.get().to_be_bytes()));
        for shard in t.router.shards().iter() {
            let snap = shard.snapshot()?;
            for prefix in [
                table_prefix(id)?,
                global_meta_key(b"ddl/pending/")?,
                global_meta_key(b"ddl/name/")?,
                global_meta_key(b"ddl/id/")?,
            ] {
                assert_eq!(snap.scan_prefix(&prefix, None, 1)?.entries.len(), 0);
            }
            for tag in [b"tables/".as_slice(), b"table_generations/"] {
                assert!(
                    snap.get(&global_meta_key(&[tag, &id.get().to_be_bytes()].concat())?)?
                        .is_none()
                );
            }
            assert!(
                snap.get(&global_meta_key(b"table_names/orders")?)?
                    .is_none()
            );
        }
        Ok(())
    }

    pub(super) fn zero_extents(node: &Node) {
        let cas = node.fabric.cas_index();
        assert_eq!(cas.live_bytes(), 0);
        for slab in node.fabric.directory().list_slab_ids(None, usize::MAX) {
            assert_eq!(cas.slab_live_extents(slab).unwrap_or(0), 0);
        }
    }

    struct Pause<'a> {
        owner: DirectTables<'a>,
        router: &'a MicroStoreTableRouter,
        fault: Fault,
    }

    impl PublicationParticipant for Pause<'_> {
        fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
            self.owner.actions(d)
        }
        fn prepare(&self, p: &Preparation) -> Result<()> {
            self.owner.prepare(p)?;
            self.owner.prepare(p)?;
            let s = &self.owner.plan.schema;
            let engine = self.router.engine_for_table(s.id)?;
            assert!(matches!(
                engine.get_table_schema(s.id),
                Err(Error::OutcomeUnknown(_))
            ));
            assert!(matches!(
                engine.get_table_schema_by_name(&s.table_name()?),
                Err(Error::OutcomeUnknown(_))
            ));
            assert!(engine.list_tables().is_err());
            assert!(engine.create_table(s).is_err());
            assert!(engine.delete_table(s.id).is_err());
            match &self.fault {
                Fault::Equality(lease) => volume::transaction::DeadlineReceipt::set_test_clock(
                    Arc::new(Fixed(lease.expires_at_ms)),
                ),
                Fault::Crash(commit) => {
                    if *commit {
                        let authority = MicroStoreTx2pcResolver(self.router);
                        let r = record(authority.decision(&DecisionRequest::Lookup(p.decision))?);
                        let winner =
                            record(authority.decision(&decide(&r.reservation, Outcome::Commit))?);
                        assert_eq!(winner.decision, Some(Outcome::Commit));
                        assert!(winner.acknowledged.is_empty());
                    }
                    std::panic::panic_any(Crash);
                }
                _ => (),
            }
            Ok(())
        }
        fn finalize(&self, p: &Preparation, o: Outcome) -> Result<()> {
            self.owner.finalize(p, o)
        }
        fn pending(&self, a: Option<&[u8]>, n: usize) -> Result<PendingPage> {
            self.owner.pending(a, n)
        }
        fn released(&self, d: &Descriptor, id: DecisionId) -> Result<bool> {
            self.owner.released(d, id)
        }
    }

    fn create(t: &MicroStoreTableRouter) -> Result<Plan> {
        let mut schema = user_schema(EmbeddedTableIdCatalog.user_table_id(t)?, "orders");
        schema.incarnation = contracts::table::allocate_table_incarnation();
        Ok(Plan {
            schema,
            change: Change::Create,
            transition_ms: 100,
        })
    }
    fn pause(
        t: &MicroStoreTableRouter,
        commit: Option<bool>,
        epochs: std::ops::Range<usize>,
    ) -> Result<(Plan, Lease)> {
        let lease = acquire(t, "first");
        let plan = create(t)?;
        let runtime = t.engine_for_table(plan.schema.id)?;
        let embedded = t.embedded_publication(plan.schema.id)?;
        let owner = Pause {
            owner: DirectTables {
                store: &embedded,
                plan: &plan,
            },
            router: t,
            fault: commit.map_or_else(|| Fault::Equality(lease.clone()), Fault::Crash),
        };
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        let d = bind(
            forwarded_intent(&lease, wire::Kind::Table, descriptor().intent)?,
            "east",
            &plan,
            &(),
        )?;
        for revoked in &stale_scopes(&principal())[epochs] {
            assert!(svc.publish(revoked, &lease, &d, &owner.owner).is_err());
            assert!(
                svc.lookup(&scope(&principal()), &d.intent)
                    .unwrap()
                    .is_none()
            );
            assert!(owner.pending(None, 1)?.entries.is_empty());
            assert!(matches!(
                runtime.get_table_schema(plan.schema.id),
                Err(Error::NotFound)
            ));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            svc.publish(&scope(&principal()), &lease, &d, &owner)
        }));
        if commit.is_some() {
            assert!(result.unwrap_err().is::<Crash>());
            assert_eq!(owner.pending(None, 1)?.entries.len(), 1);
        } else {
            assert!(result.unwrap().is_err());
            assert_eq!(svc.lookup(&scope(&principal()), &d.intent).unwrap(), None);
            assert!(owner.pending(None, 1)?.entries.is_empty());
            assert!(matches!(
                runtime.get_table_schema(plan.schema.id),
                Err(Error::NotFound)
            ));
        }
        Ok((plan, lease))
    }
    fn resume(
        t: &MicroStoreTableRouter,
        (plan, lease): (Plan, Lease),
        epochs: std::ops::Range<usize>,
    ) -> Result<()> {
        let runtime = t.engine_for_table(plan.schema.id)?;
        let embedded = t.embedded_publication(plan.schema.id)?;
        let owner = DirectTables {
            store: &embedded,
            plan: &plan,
        };
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        let p = owner.pending(None, 1)?.entries.remove(0);
        assert!(runtime.get_table_schema(plan.schema.id).is_err());
        let router = Arc::new(t.clone());
        let mut cursor = (0, None);
        for _ in 0..4 {
            assert_eq!(router.recover_table_publications(&mut cursor)?, 0);
        }
        assert_eq!(owner.pending(None, 1)?.entries, vec![p.clone()]);
        t.recover_decisions(&mut DecisionCursor {
            bucket: p.decision.bucket(),
            after: None,
        })?;
        let mut projected = 0;
        for _ in 0..4 {
            projected += router.recover_table_publications(&mut cursor)?;
        }
        assert_eq!(projected, 1);

        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
        assert!(owner.prepare(&p).is_err());
        assert_eq!(runtime.get_table_schema(plan.schema.id)?, plan.schema);
        assert!(release(t, &lease));
        let lease = acquire(t, "next");
        let principal = principal();
        let scope = scope(&principal);
        let d = &p.descriptor;
        let recover = || recover_create(t, evaluation(&lease, wire::Kind::Table));
        assert!(
            matches!(recover()?,wire::ServiceReply::Recovered{incarnation,revision,binding:wire::LiveBinding::Table(schema)} if incarnation==d.incarnation.0 && revision==plan.schema.schema_version && *schema==plan.schema)
        );
        assert_eq!(
            svc.publish(&scope, &lease, d, &owner).unwrap(),
            d.incarnation
        );
        let mut wrong = d.clone();
        wrong.intent.digest = canonical_json_digest(&"changed").unwrap();
        assert!(svc.publish(&scope, &lease, &wrong, &owner).is_err());
        let stream = Change::Stream(TableSchemaUpdate::SetStreamSpecification(
            StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 110,
            },
        ));
        for (op, change) in [
            ("stream", stream.clone()),
            ("stale", stream),
            ("delete", Change::Delete),
        ] {
            let mut intent = d.intent.clone();
            intent.operation_id = canonical_json_digest(&op).unwrap();
            intent.mutation = if change == Change::Delete {
                Mutation::Delete(d.incarnation.clone())
            } else {
                Mutation::Update(d.incarnation.clone())
            };
            let schema = if op == "delete" {
                runtime.get_table_schema(plan.schema.id)?
            } else {
                plan.schema.clone()
            };
            let next = Plan {
                schema,
                change,
                transition_ms: 120,
            };
            let mut call = evaluation(&lease, wire::Kind::Table);
            call.context.operation_id.clone_from(&intent.operation_id.0);
            call.context.expected_revision = Some(next.schema.schema_version);
            let id = d.incarnation.0.clone();
            let (action, effect) = match &next.change {
                Change::Stream(update) => (
                    wire::Action::Update(id),
                    wire::Effect::Stream(update.clone()),
                ),
                Change::Delete => (wire::Action::Delete(id), wire::Effect::Delete),
                _ => unreachable!(),
            };
            call.context.action = action;
            intent.digest =
                stack::engine::Digest(model::hex::encode(&call.context.intent_digest()?));
            let bound = bind(intent, "east", &next, &())?;
            let change_owner = DirectTables {
                store: &embedded,
                plan: &next,
            };
            if op != "stale" {
                for revoked in &stale_scopes(&principal)[epochs.clone()] {
                    assert!(svc.publish(revoked, &lease, &bound, &change_owner).is_err());
                    assert!(svc.lookup(&scope, &bound.intent).unwrap().is_none());
                    assert_eq!(runtime.get_table_schema(plan.schema.id)?, next.schema);
                }
            }
            let result = svc.publish(&scope, &lease, &bound, &change_owner);
            if op == "stale" {
                assert!(result.is_err());
            } else {
                result.unwrap();
                // The reply was lost. Replay through the gateway's mTLS route
                // after the schema changed or the table disappeared.
                assert!(
                    matches!(forward(t, call, effect)?, wire::ServiceReply::Published(id) if id == d.incarnation.0)
                );
            }
            if op != "delete" {
                assert_eq!(runtime.get_table_schema(plan.schema.id)?.schema_version, 1);
            }
        }
        assert!(matches!(
            runtime.get_table_schema(plan.schema.id),
            Err(Error::NotFound)
        ));
        empty(t, plan.schema.id)?;
        let replacement = t.create_table(&plan.schema.clone().into())?;
        assert_ne!(replacement.id, plan.schema.id);
        assert!(recover().is_err());
        owner.finalize(&p, Outcome::Commit)?;
        assert_eq!(
            t.get_table_schema_by_name(&plan.schema.table_name()?)?,
            replacement
        );
        Ok(())
    }

    #[test]
    fn expiry_at_decision() -> Result<()> {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let (plan, _) = pause(&t, None, 0..2)?;
        empty(&t, plan.schema.id)?;
        zero_extents(&node);
        Ok(())
    }
    #[test]
    fn promote_before_ack() -> Result<()> {
        // Isolate each authority in a fresh replicated journal.
        for epoch in 0..2 {
            with_promotion(
                |t| pause(t, Some(true), epoch..epoch + 1),
                |_, state| Ok(state),
                |t, state| resume(t, state, epoch..epoch + 1),
            )?;
        }
        Ok(())
    }
    #[test]
    fn restart_before_ack() -> Result<()> {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            pause(
                &node.tables(Arc::new(EmbeddedTableIdCatalog)),
                Some(true),
                0..2,
            )?
        };
        let node = Node::open(dir.path())?;
        resume(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state, 0..2)?;
        zero_extents(&node);
        Ok(())
    }
    #[test]
    fn unknown_until_abort() -> Result<()> {
        let dir = TempDir::new()?;
        let (plan, _) = {
            let node = Node::open(dir.path())?;
            pause(
                &node.tables(Arc::new(EmbeddedTableIdCatalog)),
                Some(false),
                0..2,
            )?
        };
        let node = Node::open(dir.path())?;
        let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        t.decision_clock = Arc::new(Fixed(u64::MAX));
        let runtime = t.engine_for_table(plan.schema.id)?;
        let embedded = t.embedded_publication(plan.schema.id)?;
        let owner = DirectTables {
            store: &embedded,
            plan: &plan,
        };
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        let p = owner.pending(None, 1)?.entries.remove(0);
        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
        assert!(matches!(
            runtime.get_table_schema(plan.schema.id),
            Err(Error::OutcomeUnknown(_))
        ));
        t.recover_decisions(&mut DecisionCursor {
            bucket: p.decision.bucket(),
            after: None,
        })?;
        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
        assert!(matches!(
            runtime.get_table_schema(plan.schema.id),
            Err(Error::NotFound)
        ));
        assert_eq!(
            svc.lookup(&scope(&principal()), &p.descriptor.intent)
                .unwrap(),
            None
        );
        Ok(())
    }

    use contracts::table::ddl_publication::DirectDdlStore;
    use stack::publication::table::{
        ClusterImage, PartitionReply as Reply, PartitionRequest as Rpc, physical_id,
    };

    fn rpc(t: &MicroStoreTableRouter, request: Rpc) -> Result<Reply> {
        let primary = t
            .clone()
            .with_table_id_authority(Arc::new(UnreachableTableIdAuthority));
        let bytes = primary.table_publication(&serde_json::to_vec(&request).unwrap())?;
        serde_json::from_slice(&bytes).map_err(Error::backend)
    }

    fn fenced(t: &MicroStoreTableRouter, s: &TableSchema) -> Result<()> {
        let cached = t.with_fences(&[(s.id, s.incarnation_fingerprint())]);
        assert!(matches!(
            cached.get_table_schema(s.id),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(cached.get_directory(s.id).is_err());
        assert!(
            cached
                .get_item(&GetItemReq {
                    table_id: s.id,
                    key: key("row"),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new()
                })
                .is_err()
        );
        assert!(
            cached
                .put_item(&PutItemReq {
                    table_id: s.id,
                    item: item("row", "stale"),
                    condition: None,
                    return_values: ReturnValues::None
                })
                .is_err()
        );
        Ok(())
    }

    struct Stage<'a> {
        t: &'a MicroStoreTableRouter,
        plan: Plan,
        dir: PartitionDirectorySnapshot,
        fault: Fault,
    }
    impl PublicationParticipant for Stage<'_> {
        fn actions(&self, _: &Descriptor) -> Result<Vec<TransactWriteAction>> {
            Ok(vec![])
        }
        fn prepare(&self, p: &Preparation) -> Result<()> {
            let image = Box::new(ClusterImage {
                plan: self.plan.clone(),
                placement: self.dir.clone(),
                reference: p.clone(),
            });
            assert!(matches!(
                rpc(self.t, Rpc::Verify(Box::new(p.clone())))?,
                Reply::Evidence(None)
            ));
            let mut wrong = p.clone();
            wrong.transaction_digest[0] ^= 1;
            assert!(rpc(self.t, Rpc::Verify(Box::new(wrong))).is_err());
            for _ in 0..2 {
                rpc(self.t, Rpc::Stage(image.clone()))?;
            }
            fenced(self.t, &self.plan.schema)?;
            if let Fault::Equality(lease) = &self.fault {
                volume::transaction::DeadlineReceipt::set_test_clock(Arc::new(Fixed(
                    lease.expires_at_ms,
                )));
                return Ok(());
            }
            if matches!(self.fault, Fault::Crash(true)) {
                let authority = MicroStoreTx2pcResolver(self.t);
                let r = record(authority.decision(&DecisionRequest::Lookup(p.decision))?);
                let winner = record(authority.decision(&decide(&r.reservation, Outcome::Commit))?);
                assert_eq!(winner.decision, Some(Outcome::Commit));
                assert!(winner.acknowledged.is_empty());
            }
            std::panic::panic_any(Crash)
        }
        fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
            assert_eq!(outcome, Outcome::Abort);
            assert!(matches!(
                rpc(self.t, Rpc::Verify(Box::new(p.clone())))?,
                Reply::Evidence(Some(Outcome::Abort))
            ));
            rpc(
                self.t,
                Rpc::Release(
                    Box::new(ClusterImage {
                        plan: self.plan.clone(),
                        placement: self.dir.clone(),
                        reference: p.clone(),
                    }),
                    outcome,
                ),
            )?;
            Ok(())
        }
        fn pending(&self, _: Option<&[u8]>, _: usize) -> Result<PendingPage> {
            unreachable!()
        }
        fn released(&self, _: &Descriptor, _: DecisionId) -> Result<bool> {
            unreachable!()
        }
    }

    fn partition_promotion(commit: bool) -> Result<()> {
        with_promotion(
            |t| {
                let lease = acquire(t, "worker");
                let schema = t.create_table(&user_schema(TableId(1), "orders").into())?;
                let dir = t.get_directory(schema.id)?;
                let plan = Plan {
                    schema: schema.clone(),
                    transition_ms: 200,
                    change: Change::Stream(TableSchemaUpdate::SetStreamSpecification(
                        StreamSpecification {
                            enabled: true,
                            view_type: Some(StreamViewType::NewImage),
                            label_ms: 200,
                        },
                    )),
                };
                let mut intent = descriptor().intent;
                intent.mutation = Mutation::Update(physical_id(&schema));
                let d = bind(intent, "east", &plan, &dir)?;
                let owner = Stage {
                    t,
                    plan,
                    dir,
                    fault: Fault::Crash(commit),
                };
                let svc = StackPublicationService::new(Arc::new(t.clone()));
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    svc.publish(&scope(&principal()), &lease, &d, &owner)
                }))
                .unwrap_err();
                assert!(panic.is::<Crash>());
                Ok((schema, d, lease))
            },
            |_, state| Ok(state),
            |t, (schema, d, lease)| {
                let rt = t.engine_for_table(schema.id)?;
                let raw = rt.engine().pending_ddl(None, 1)?.images.remove(0);
                let image: Box<ClusterImage> = serde_json::from_slice(&raw).unwrap();
                let p = &image.reference;
                fenced(t, &schema)?;
                let mut promoted = t.clone();
                promoted.decision_clock = Arc::new(Fixed(u64::MAX));
                if commit {
                    assert!(rpc(t, Rpc::Verify(Box::new(p.clone()))).is_err());
                } else {
                    assert!(matches!(
                        rpc(t, Rpc::Verify(Box::new(p.clone())))?,
                        Reply::Evidence(None)
                    ));
                }
                promoted.recover_decisions(&mut DecisionCursor {
                    bucket: p.decision.bucket(),
                    after: None,
                })?;
                let Reply::Evidence(Some(outcome)) = rpc(t, Rpc::Verify(Box::new(p.clone())))?
                else {
                    panic!("missing winner")
                };
                let svc = StackPublicationService::new(Arc::new(t.clone()));
                assert_eq!(
                    svc.lookup(&scope(&principal()), &d.intent).unwrap(),
                    commit.then_some(d.incarnation.clone())
                );
                if commit {
                    assert_eq!(outcome, Outcome::Commit);
                    for _ in 0..2 {
                        rpc(t, Rpc::Install(image.clone()))?;
                        fenced(t, &schema)?;
                    }
                } else {
                    assert_eq!(outcome, Outcome::Abort);
                }
                for _ in 0..2 {
                    rpc(t, Rpc::Release(image.clone(), outcome))?;
                }
                if commit {
                    assert!(release(t, &lease));
                    let next = acquire(t, "new-owner");
                    let owner = Stage {
                        t,
                        plan: image.plan.clone(),
                        dir: image.placement.clone(),
                        fault: Fault::Crash(false),
                    };
                    assert_eq!(
                        svc.publish(&scope(&principal()), &next, &d, &owner)
                            .unwrap(),
                        d.incarnation
                    );
                    let mut conflict = d.clone();
                    conflict.intent.digest = canonical_json_digest(&"different update").unwrap();
                    assert!(
                        svc.publish(&scope(&principal()), &next, &conflict, &owner)
                            .is_err()
                    );
                }
                assert!(rpc(t, Rpc::Stage(image)).is_err());
                assert_eq!(
                    t.get_table_schema(schema.id)?.schema_version,
                    u64::from(commit)
                );
                t.delete_table(schema.id)?;
                empty(t, schema.id)
            },
        )
    }

    #[test]
    fn cached_partition_promoted_after_decision() -> Result<()> {
        partition_promotion(true)
    }
    #[test]
    fn cached_partition_promoted_before_decision() -> Result<()> {
        partition_promotion(false)
    }

    #[test]
    fn partition_expiry_before_commit_has_no_effect_or_receipt() -> Result<()> {
        let root = TempDir::new()?;
        let node = Node::open(root.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let lease = acquire(&t, "worker");
        let schema = t.create_table(&user_schema(TableId(1), "orders").into())?;
        let dir = t.get_directory(schema.id)?;
        let plan = Plan {
            schema: schema.clone(),
            transition_ms: 250,
            change: Change::Delete,
        };
        let mut intent = descriptor().intent;
        intent.mutation = Mutation::Delete(physical_id(&schema));
        let d = bind(intent, "east", &plan, &dir)?;
        let owner = Stage {
            t: &t,
            plan,
            dir,
            fault: Fault::Equality(lease.clone()),
        };
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        assert!(
            svc.publish(&scope(&principal()), &lease, &d, &owner)
                .is_err()
        );
        assert_eq!(svc.lookup(&scope(&principal()), &d.intent).unwrap(), None);
        assert_eq!(t.get_table_schema(schema.id)?, schema);
        t.delete_table(schema.id)?;
        empty(&t, schema.id)?;
        zero_extents(&node);
        Ok(())
    }
}

#[test]
fn rdb_receipt_survives_promotion_with_atomic_schema_and_extensions() -> Result<()> {
    rdb_recovery(false)
}

#[test]
fn rdb_receipt_survives_restart_with_atomic_schema_and_extensions() -> Result<()> {
    rdb_recovery(true)
}

fn rdb_engine(t: &MicroStoreTableRouter) -> Arc<rdb::RdbEngine> {
    rdb::RdbEngine::open(
        Arc::new(crate::runtime::rdb::MicroStoreRdbRouter {
            router: t.router.clone(),
        }),
        t.slab.clone(),
        contracts::table::PlatformTableClient::from_unified(Arc::new(t.clone())),
        None,
        Default::default(),
    )
}

fn rdb_recovery(restart: bool) -> Result<()> {
    use contracts::{rdb::ScramVerifier, stack_rpc::rdb::Admission, table::PlatformTableClient};
    use wire::{Effect, Kind, ServiceReply};
    let body=br#"{"adminSecretArn":"arn:gamja:secretsmanager:east:acme:secret:admin","plan":{"type":"database","extensions":["vector","aws_sqs"]}}"#;
    let request = |lease: &Lease, action| {
        let mut e = evaluation(lease, Kind::RdbDatabase);
        e.context
            .dependencies
            .insert("cluster".into(), "primary".into());
        e.context.payload = model::ChunkId::from_bytes(body).0;
        e.context.action = action;
        e
    };
    let verifier = ScramVerifier::generate("catalog-test").unwrap();
    let catalog = |t: &MicroStoreTableRouter| {
        rdb::RdbCatalog::with_bootstrap_scram_verifier(
            PlatformTableClient::from_unified(Arc::new(t.clone())),
            Some(verifier.format()),
        )
    };
    let challenge = |t: &MicroStoreTableRouter, lease: &Lease| {
        forward(
            t,
            request(lease, wire::Action::Create),
            Effect::RdbChallenge {
                admin: "postgres".into(),
            },
        )
    };
    let admission = |t: &MicroStoreTableRouter, lease: &Lease, action: wire::Action| -> Result<_> {
        let ServiceReply::RdbChallenge { nonce, .. } = forward(
            t,
            request(lease, action.clone()),
            Effect::RdbChallenge {
                admin: "postgres".into(),
            },
        )?
        else {
            panic!("missing challenge")
        };
        Ok(Effect::Rdb(Box::new(Admission {
            body: body.into(),
            admin: "postgres".into(),
            proof: model::crypto::hmac_sha256(&verifier.server_key, &nonce),
            role_verifier: None,
        })))
    };
    let publish = |t: &MicroStoreTableRouter| -> Result<_> {
        let old = acquire(t, "old");
        let cat = catalog(t);
        assert!(challenge(t, &old).is_err());
        cat.ensure_bootstrap("primary").unwrap();
        let stale = admission(t, &old, wire::Action::Create)?;
        assert!(release(t, &old));
        let lease = acquire(t, "new");
        assert!(forward(t, request(&old, wire::Action::Create), stale).is_err());
        let revoked = admission(t, &lease, wire::Action::Create)?;
        let mut admin = cat.get_role("primary", "postgres").unwrap().unwrap();
        admin.is_superuser = false;
        cat.put_role(&admin).unwrap();
        assert!(forward(t, request(&lease, wire::Action::Create), revoked).is_err());
        admin.is_superuser = true;
        admin.scram_verifier = None;
        cat.put_role(&admin).unwrap();
        assert!(challenge(t, &lease).is_err());
        admin.scram_verifier = Some(verifier.format());
        cat.put_role(&admin).unwrap();
        let Effect::Rdb(mut bad) = admission(t, &lease, wire::Action::Create)? else {
            unreachable!()
        };
        bad.proof[0] ^= 1;
        assert!(forward(t, request(&lease, wire::Action::Create), Effect::Rdb(bad)).is_err());
        assert!(cat.get_database("primary", "orders").unwrap().is_none());
        assert!(matches!(
            forward(
                t,
                request(&lease, wire::Action::Recover),
                admission(t, &lease, wire::Action::Recover)?
            )?,
            ServiceReply::Missing
        ));
        let ServiceReply::Published(id) = forward(
            t,
            request(&lease, wire::Action::Create),
            admission(t, &lease, wire::Action::Create)?,
        )?
        else {
            panic!("no receipt")
        };
        Ok((lease, id))
    };
    let recover = |t: &MicroStoreTableRouter, (lease, id): (Lease, String)| -> Result<()> {
        assert!(release(t, &lease));
        let next = acquire(t, "takeover");
        assert!(
            matches!(forward(t,request(&next,wire::Action::Recover),admission(t,&next,wire::Action::Recover)?)?,ServiceReply::RdbState{incarnation:Some(recovered),revision:Some(1),..} if recovered==id)
        );
        assert!(
            matches!(forward(t,request(&next,wire::Action::Create),admission(t,&next,wire::Action::Create)?)?,ServiceReply::Published(replayed) if replayed==id)
        );
        let cat = catalog(t);
        let db = cat.get_database("primary", "orders").unwrap().unwrap();
        assert_eq!(db.extensions.len(), 2);
        assert!(cat.get_schema(db.db_id, "public").unwrap().is_some());

        // Ordinary removal must never manufacture a signed operation receipt.
        cat.delete_schema(db.db_id, "public").unwrap();
        cat.delete_database("primary", "orders").unwrap();
        assert!(cat.list_schemas(db.db_id).unwrap().is_empty());
        assert_eq!(cat.list_databases("primary").unwrap().len(), 1);
        assert!(
            forward(
                t,
                request(&next, wire::Action::Recover),
                admission(t, &next, wire::Action::Recover)?
            )
            .is_err()
        );
        Ok(())
    };
    if restart {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            publish(&node.tables(Arc::new(EmbeddedTableIdCatalog)))?
        };
        let node = Node::open(dir.path())?;
        recover(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state)
    } else {
        with_promotion(
            publish,
            |t, state| {
                assert!(challenge(t, &state.0).is_err());
                Ok(state)
            },
            recover,
        )
    }
}
