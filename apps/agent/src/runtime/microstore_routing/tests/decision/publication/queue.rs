//! Four-store SQS publication at the boundary between prepare and decision.
use super::*;
use crate::runtime::sqs::MicroStoreSqsRouter;
use contracts::sqs::CreateQueueReq;
use sqs::{
    SqsConfig, SqsEngine,
    catalog::{QueueChange, SqsCatalog},
};

fn engine(t: &MicroStoreTableRouter) -> Arc<SqsEngine> {
    SqsEngine::open_with_router(
        Arc::new(MicroStoreSqsRouter::new(t.router.clone())),
        t.slab.clone(),
        Arc::new(t.clone()),
        Arc::new(t.clone()),
        SqsConfig {
            region: "east".into(),
            ..Default::default()
        },
    )
}

fn catalog(t: &MicroStoreTableRouter) -> SqsCatalog {
    SqsCatalog::new(
        Arc::new(t.clone()),
        Arc::new(t.clone()),
        "east",
        SqsConfig::default().endpoint_base,
    )
}

fn intent() -> Intent {
    let mut i = descriptor().intent;
    i.address.kind = ResourceKind::Queue;
    i
}

fn create() -> QueueChange {
    QueueChange::Create {
        attributes: BTreeMap::new(),
        tags: BTreeMap::new(),
    }
}

fn ordinary() -> CreateQueueReq {
    CreateQueueReq {
        namespace: "acme".into(),
        queue_name: "orders".into(),
        ..Default::default()
    }
}

const PK: &str = "acme/orders";

fn assert_empty_catalog(t: &MicroStoreTableRouter) -> Result<()> {
    let id = t
        .get_table_schema_by_name(&TableName::parse(platform_specs::SQS_QUEUES_TABLE)?)?
        .id;
    let rt = t.engine_for_table(id)?;
    let snap = rt.engine().store().snapshot()?;
    for prefix in [
        ::table::keys::row_prefix(id)?,
        ::table::keys::gsi_table_prefix(id)?,
        ::table::keys::global_meta_key(b"2pc_lock/")?,
        ::table::keys::global_meta_key(b"2pc/")?,
    ] {
        assert!(snap.scan_prefix(&prefix, None, 1)?.entries.is_empty());
    }
    Ok(())
}

struct Pause<'a> {
    t: &'a MicroStoreTableRouter,
    participant: &'a dyn PublicationParticipant,
    fault: Fault,
}

impl PublicationParticipant for Pause<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        if let Fault::Transfer(l) = &self.fault {
            assert!(release(self.t, l));
            acquire(self.t, "next");
        }
        self.participant.actions(d)
    }

    fn prepare(&self, p: &Preparation) -> Result<()> {
        self.participant.prepare(p)?;
        let c = catalog(self.t);
        assert!(c.get_queue_by_pk_uncached_active(PK).is_err());
        assert!(c.list_queues("acme", None, None, None).is_err());
        assert!(c.create_queue(&ordinary()).is_err());
        assert!(
            c.list_dlq_source_queues("arn:gamja:sqs:east:acme:orders", None, None)
                .is_err()
        );
        match &self.fault {
            Fault::Crash(commit) => {
                if *commit {
                    let a = MicroStoreTx2pcResolver(self.t);
                    let r = record(a.decision(&DecisionRequest::Lookup(p.decision))?);
                    let winner = record(a.decision(&decide(&r.reservation, Outcome::Commit))?);
                    assert_eq!(winner.decision, Some(Outcome::Commit));
                    assert!(winner.acknowledged.is_empty());
                }
                std::panic::panic_any(p.clone());
            }
            Fault::Equality(lease) => volume::transaction::DeadlineReceipt::set_test_clock(
                Arc::new(Fixed(lease.expires_at_ms)),
            ),
            _ => unreachable!(),
        }
        Ok(())
    }

    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        self.participant.finalize(p, outcome)
    }
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        self.participant.pending(after, limit)
    }
    fn released(&self, d: &Descriptor, id: DecisionId) -> Result<bool> {
        self.participant.released(d, id)
    }
}

fn interrupt(
    t: &MicroStoreTableRouter,
    fault: impl FnOnce(&Lease) -> Fault,
) -> Option<(Preparation, Lease)> {
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let lease = acquire(t, "first");
    let user = principal();
    let s = scope(&user);
    let (d, owner) = svc
        .queue_plan(&engine(t), &s, &intent(), &create())
        .unwrap();
    let pause = Pause {
        t,
        participant: &owner,
        fault: fault(&lease),
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.publish(&s, &lease, &d, &pause)
    })) {
        Err(payload) => Some((*payload.downcast::<Preparation>().unwrap(), lease)),
        Ok(result) => {
            assert!(result.is_err());
            assert!(svc.lookup(&s, &intent()).unwrap().is_none());
            assert!(
                catalog(t)
                    .get_queue_by_pk_uncached_active(PK)
                    .unwrap()
                    .is_none()
            );
            None
        }
    }
}

#[test]
fn queue_transfer_and_deadline_abort() -> Result<()> {
    for transfer in [true, false] {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        assert!(
            interrupt(&t, |l| if transfer {
                Fault::Transfer(l.clone())
            } else {
                Fault::Equality(l.clone())
            })
            .is_none()
        );
    }
    Ok(())
}

fn recover(t: &MicroStoreTableRouter, state: (Preparation, Lease)) -> Result<()> {
    let (prep, old) = state;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let e = engine(t);
    let user = principal();
    let s = scope(&user);
    let i = intent();
    assert!(svc.recover_queue_create(&e, &s, &i).is_err());
    let mut cursor = DecisionCursor {
        bucket: prep.decision.bucket(),
        after: None,
    };
    t.recover_decisions(&mut cursor)?;
    let r = record(MicroStoreTx2pcResolver(t).decision(&DecisionRequest::Lookup(prep.decision))?);
    assert!(r.settled());
    for participant in &r.reservation.participants {
        let rt = t.engine_for_table(participant.table)?;
        let snap = rt.engine().store().snapshot()?;
        for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
            assert!(
                snap.scan_prefix(&::table::keys::global_meta_key(prefix)?, None, 1)?
                    .entries
                    .is_empty()
            );
        }
    }
    assert!(release(t, &old));
    let next = acquire(t, "next");
    if r.decision == Some(Outcome::Abort) {
        assert!(svc.recover_queue_create(&e, &s, &i).unwrap().is_none());
        assert!(
            catalog(t)
                .get_queue_by_pk_uncached_active(PK)
                .unwrap()
                .is_none()
        );
        return assert_empty_catalog(t);
    }
    let (id, row) = svc.recover_queue_create(&e, &s, &i).unwrap().unwrap();
    assert_eq!(id, prep.descriptor.incarnation);
    assert_eq!(row.revision, 1);
    assert!(svc.publish_queue(&e, &s, &old, &i, &create()).is_err());
    assert_eq!(svc.publish_queue(&e, &s, &next, &i, &create()).unwrap(), id);
    let changed = QueueChange::Create {
        attributes: BTreeMap::from([("DelaySeconds".into(), "10".into())]),
        tags: BTreeMap::new(),
    };
    assert!(svc.publish_queue(&e, &s, &next, &i, &changed).is_err());
    assert_eq!(catalog(t).get_queue_by_pk(PK).unwrap(), row);
    Ok(())
}

#[test]
fn queue_crash_promote_before_ack() -> Result<()> {
    with_promotion(
        |t| Ok(interrupt(t, |_| Fault::Crash(true)).unwrap()),
        |_, state| Ok(state),
        recover,
    )
}

#[test]
fn queue_crash_restart_unknown_and_committed() -> Result<()> {
    for commit in [false, true] {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), |_| {
                Fault::Crash(commit)
            })
            .unwrap()
        };
        let node = Node::open(dir.path())?;
        let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        if !commit {
            assert!(catalog(&t).get_queue_by_pk_uncached_active(PK).is_err());
            assert!(!release(&t, &state.1));
            t.decision_clock = Arc::new(Fixed(u64::MAX));
        }
        recover(&t, state)?;
    }
    Ok(())
}

#[test]
fn queue_ordinary_create_attribute_race_and_reused_url() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let lease = acquire(&t, "first");
    let e = engine(&t);
    let user = principal();
    let s = scope(&user);
    let i = intent();
    let c = catalog(&t);
    let id = svc.publish_queue(&e, &s, &lease, &i, &create()).unwrap();
    let original = c.get_queue_by_pk(PK).unwrap();
    let wrong_region = Scope {
        principal: &user,
        region: "west",
    };
    assert!(svc.recover_queue_create(&e, &wrong_region, &i).is_err());
    let mut wrong = i.clone();
    wrong.target.account = "other".into();
    assert!(svc.recover_queue_create(&e, &s, &wrong).is_err());
    let mut wrong = i.clone();
    wrong.digest = canonical_json_digest(&"conflicting intent").unwrap();
    assert!(svc.recover_queue_create(&e, &s, &wrong).is_err());
    assert!(
        svc.publish_queue(&e, &s, &lease, &wrong, &create())
            .is_err()
    );
    assert!(!c.create_queue(&ordinary()).unwrap().1);
    let mut update = i.clone();
    update.operation_id = canonical_json_digest(&"edit").unwrap();
    update.mutation = Mutation::Update(id.clone());
    let attrs = |revision| QueueChange::Attributes {
        revision,
        attributes: BTreeMap::from([("DelaySeconds".into(), "5".into())]),
    };
    let (d, p) = svc.queue_plan(&e, &s, &update, &attrs(1)).unwrap();
    c.set_queue_attributes(
        PK,
        &BTreeMap::from([("VisibilityTimeout".into(), "99".into())]),
    )
    .unwrap();
    assert!(svc.publish(&s, &lease, &d, &p).is_err());
    assert!(svc.lookup(&s, &update).unwrap().is_none());
    svc.publish_queue(&e, &s, &lease, &update, &attrs(2))
        .unwrap();
    let live = svc.recover_queue_create(&e, &s, &i).unwrap().unwrap().1;
    assert_eq!(
        (live.delay_seconds, live.visibility_timeout, live.revision),
        (5, 99, 3)
    );
    let mut delete = i.clone();
    delete.operation_id = canonical_json_digest(&"remove").unwrap();
    delete.mutation = Mutation::Delete(id.clone());
    let remove = QueueChange::Delete { revision: 3 };
    // Lose the reply after Table delivery but before cell cleanup.
    let (d, p) = svc.queue_plan(&e, &s, &delete, &remove).unwrap();
    svc.publish(&s, &lease, &d, &p).unwrap();
    assert!(c.get_queue_by_url(&original.queue_url, "root").is_err());
    assert!(c.create_queue(&ordinary()).is_err());
    svc.publish_queue(&e, &s, &lease, &delete, &remove).unwrap();
    assert!(c.get_queue_by_pk_uncached_active(PK).unwrap().is_none());
    assert_empty_catalog(&t)?;
    let mut other = i.clone();
    other.operation_id = canonical_json_digest(&"other").unwrap();
    let (d, p) = svc.queue_plan(&e, &s, &other, &create()).unwrap();
    assert!(c.create_queue(&ordinary()).unwrap().1);
    assert!(svc.publish(&s, &lease, &d, &p).is_err());
    assert!(svc.lookup(&s, &other).unwrap().is_none());
    assert!(svc.recover_queue_create(&e, &s, &i).unwrap().is_none());
    assert_eq!(
        svc.publish_queue(&e, &s, &lease, &i, &create()).unwrap(),
        id
    );
    svc.publish_queue(&e, &s, &lease, &delete, &remove).unwrap();
    let replacement = c.get_queue_by_url(&original.queue_url, "root").unwrap();
    assert_ne!(replacement.generation, original.generation);
    update.operation_id = canonical_json_digest(&"stale").unwrap();
    assert!(
        svc.publish_queue(&e, &s, &lease, &update, &attrs(1))
            .is_err()
    );
    assert_eq!(c.get_queue_by_pk(PK).unwrap(), replacement);
    Ok(())
}
