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
