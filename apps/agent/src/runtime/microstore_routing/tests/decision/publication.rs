//! Real four-store votes plus a separate owner slot. No sleeps or wall-time races.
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
        principal: p,
        region: "east",
    }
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
fn acquire(t: &MicroStoreTableRouter, holder: &str) -> Lease {
    let Response::Lease(l) = Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: descriptor().intent.target,
            op: Operation::AcquireLease {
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
        }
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
        assert!(service.publish(&scope(&p), &lease, &d, &owner).is_err());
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
    let mut cursor = DecisionCursor {
        bucket: prep.decision.bucket(),
        after: None,
    };
    assert_eq!(t.recover_decisions(&mut cursor)?, 6);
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
        principal: &principal,
        region: "west",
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
    let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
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
    assert_eq!(
        t.recover_decisions(&mut DecisionCursor {
            bucket: prep.decision.bucket(),
            after: None
        })?,
        6
    );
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
    assert!(release(&t, &lease));
    let next = acquire(&t, "other");
    assert_eq!(
        svc.publish(&scope(&principal()), &next, &prep.descriptor, &owner)
            .unwrap(),
        prep.descriptor.incarnation
    );
    owner.check(true)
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

    fn zero_extents(node: &Node) {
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
    fn pause(t: &MicroStoreTableRouter, commit: Option<bool>) -> Result<(Plan, Lease)> {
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
        let d = bind(descriptor().intent, "east", &plan, &())?;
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
    fn resume(t: &MicroStoreTableRouter, (plan, lease): (Plan, Lease)) -> Result<()> {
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
            let bound = bind(intent, "east", &next, &())?;
            let change_owner = DirectTables {
                store: &embedded,
                plan: &next,
            };
            let result = svc.publish(&scope, &lease, &bound, &change_owner);
            if op == "stale" {
                assert!(result.is_err());
            } else {
                result.unwrap();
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
        let (plan, _) = pause(&t, None)?;
        empty(&t, plan.schema.id)?;
        zero_extents(&node);
        Ok(())
    }
    #[test]
    fn promote_before_ack() -> Result<()> {
        with_promotion(|t| pause(t, Some(true)), |_, state| Ok(state), resume)
    }
    #[test]
    fn restart_before_ack() -> Result<()> {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            pause(&node.tables(Arc::new(EmbeddedTableIdCatalog)), Some(true))?
        };
        let node = Node::open(dir.path())?;
        resume(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state)?;
        zero_extents(&node);
        Ok(())
    }
    #[test]
    fn unknown_until_abort() -> Result<()> {
        let dir = TempDir::new()?;
        let (plan, _) = {
            let node = Node::open(dir.path())?;
            pause(&node.tables(Arc::new(EmbeddedTableIdCatalog)), Some(false))?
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
