//! Four-store SQS publication at the boundary between prepare and decision.
use super::*;
use crate::runtime::sqs::MicroStoreSqsRouter;
use contracts::{
    slab::{ContentId, SlabId},
    sqs::{CreateQueueReq, SendMessageReq, SqsPort},
};
use replication::slab::SlabFabric;
use sqs::{
    SqsConfig, SqsEngine,
    catalog::{QueueChange, QueueRecord, SqsCatalog},
    cell::store::{msg_prefix, queue_hash},
};

pub(super) fn engine(t: &MicroStoreTableRouter) -> Arc<SqsEngine> {
    engine_with_slab(t, t.slab.clone())
}

fn engine_with_slab(t: &MicroStoreTableRouter, slab: Arc<dyn SlabPort>) -> Arc<SqsEngine> {
    SqsEngine::open_with_router(
        Arc::new(MicroStoreSqsRouter::new(t.router.clone())),
        slab,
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

fn message_count(t: &MicroStoreTableRouter, row: &QueueRecord) -> Result<usize> {
    let prefix = msg_prefix(&queue_hash(&row.storage_key));
    let shards = t.router.shards();
    assert_eq!(shards.len(), 4);
    let mut count = 0;
    for shard in shards.iter() {
        let snap = shard.snapshot()?;
        count += snap.scan_prefix(&prefix, None, 3)?.entries.len();
    }
    Ok(count)
}

struct Spill {
    content: ContentId,
    slab: SlabId,
}

impl Spill {
    fn check(&self, fabric: &SlabFabric, live: bool) {
        let cas = fabric.cas_index();
        assert_eq!(
            cas.refcount_of(self.content).unwrap_or_default(),
            u64::from(live)
        );
        assert_eq!(
            cas.slab_live_extents(self.slab).unwrap_or_default(),
            u64::from(live)
        );
        assert_eq!(cas.lookup_live_ptr(self.content).is_some(), live);
        if !live {
            assert_eq!(cas.live_bytes(), 0);
        }
    }
}

fn seed(
    t: &MicroStoreTableRouter,
    e: &SqsEngine,
    row: &QueueRecord,
    fabric: &SlabFabric,
) -> Result<Spill> {
    let body = "z".repeat(8192);
    let content = ContentId::from_bytes(body.as_bytes());
    // Send is synchronous behind the port future. Poll on the blocking
    // caller thread so quorum approval can wait for its completion.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for message_body in ["inline".to_owned(), body] {
        let req = SendMessageReq {
            queue_url: row.queue_url.clone(),
            message_body,
            ..Default::default()
        };
        let std::task::Poll::Ready(result) = e.send_message(&req).as_mut().poll(&mut cx) else {
            panic!("send unexpectedly yielded");
        };
        result.unwrap();
    }
    assert_eq!(message_count(t, row)?, 2);
    let slab = fabric.cas_index().lookup_live_ptr(content).unwrap().slab_id;
    let spill = Spill { content, slab };
    spill.check(fabric, true);
    Ok(spill)
}

struct InterruptedDelete {
    row: QueueRecord,
    lease: Lease,
    delete: Intent,
    spill: Spill,
    decision: DecisionId,
}

fn stop_delete(t: &MicroStoreTableRouter, fabric: Arc<SlabFabric>) -> Result<InterruptedDelete> {
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let lease = acquire(t, "first");
    let e = engine_with_slab(t, fabric.clone());
    let user = principal();
    let s = scope(&user);
    let id = svc
        .publish_queue(&e, &s, &lease, &intent(), &create())
        .unwrap();
    let row = catalog(t).get_queue_by_pk(PK).unwrap();
    let spill = seed(t, &e, &row, &fabric)?;
    let delete = Intent {
        mutation: Mutation::Delete(id.clone()),
        operation_id: canonical_json_digest(&"remove").unwrap(),
        ..intent()
    };
    let (d, p) = svc
        .queue_plan(
            &e,
            &s,
            &delete,
            &QueueChange::Delete {
                revision: row.revision,
            },
        )
        .unwrap();
    // Stop immediately after the durable commit, before any acknowledgement.
    let pause = Pause {
        t,
        participant: &p,
        fault: Fault::Crash(true),
    };
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.publish(&s, &lease, &d, &pause)
    }));
    let prep = crash.unwrap_err().downcast::<Preparation>().unwrap();
    assert_eq!(prep.descriptor.incarnation, id);
    Ok(InterruptedDelete {
        decision: prep.decision,
        row,
        lease,
        delete,
        spill,
    })
}

fn replay_delete(
    t: &MicroStoreTableRouter,
    fabric: Arc<SlabFabric>,
    state: InterruptedDelete,
) -> Result<Spill> {
    let InterruptedDelete {
        decision,
        row,
        lease,
        delete,
        spill,
    } = state;
    assert_eq!(message_count(t, &row)?, 2);
    spill.check(&fabric, true);
    t.recover_decisions(&mut DecisionCursor {
        bucket: decision.bucket(),
        after: None,
    })?;
    let r = record(MicroStoreTx2pcResolver(t).decision(&DecisionRequest::Lookup(decision))?);
    assert_eq!(r.decision, Some(Outcome::Commit));
    assert!(r.settled());
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let e = engine_with_slab(t, fabric.clone());
    let user = principal();
    let s = scope(&user);
    let table = t.get_table_schema_by_name(&TableName::parse(platform_specs::SQS_QUEUES_TABLE)?)?;
    let tombstone = e
        .published_queue(table.id, "acme", "orders")
        .unwrap()
        .unwrap();
    assert!(tombstone.deleting);
    assert_eq!(tombstone.generation, row.generation);
    assert!(release(t, &lease));
    let next = acquire(t, "next");
    let remove = QueueChange::Delete {
        revision: row.revision,
    };
    for _ in 0..2 {
        let id = svc.publish_queue(&e, &s, &next, &delete, &remove).unwrap();
        assert_eq!(Mutation::Delete(id), delete.mutation);
        assert_empty_catalog(t)?;
        assert_eq!(message_count(t, &row)?, 0);
        assert!(
            !t.router
                .is_key_pinned(&pool::microstore::sqs_queue_route_key(
                    row.storage_key.as_bytes()
                ))
        );
        spill.check(&fabric, false);
    }
    Ok(spill)
}

#[test]
fn queue_delete_restart_after_decision() -> Result<()> {
    let dir = TempDir::new()?;
    let open = || -> Result<_> {
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let fabric = t
            .router
            .primary_shard()
            .pool()
            .blob()
            .fabric()
            .unwrap()
            .clone();
        Ok((node, t, fabric))
    };
    let state = {
        let (_node, t, fabric) = open()?;
        stop_delete(&t, fabric)?
    };
    let row = state.row.clone();
    let spill = {
        let (_node, t, fabric) = open()?;
        replay_delete(&t, fabric, state)?
    };
    let (_node, t, fabric) = open()?;
    assert_eq!(message_count(&t, &row)?, 0);
    spill.check(&fabric, false);
    assert_empty_catalog(&t)
}

#[test]
fn queue_delete_promote_after_decision() -> Result<()> {
    // Quorum replicates the four KV shards. Remount the payload plane from
    // its own image on handoff, retaining no in-memory CAS state.
    let dir = TempDir::new()?;
    let open = || -> Result<_> {
        Ok(Arc::new(SlabFabric::open_embedded_image(
            dir.path().join("payload.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?))
    };
    with_promotion(
        |t| stop_delete(t, open()?),
        |_, state| Ok(state),
        |t, state| {
            let spill = replay_delete(t, open()?, state)?;
            spill.check(open()?.as_ref(), false);
            Ok(())
        },
    )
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
    // Advance only the orphan sweep. Lease operations still use the live router.
    let mut recovery = t.clone();
    recovery.decision_clock = Arc::new(Fixed(u64::MAX));
    recovery.recover_decisions(&mut cursor)?;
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
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        if !commit {
            assert!(catalog(&t).get_queue_by_pk_uncached_active(PK).is_err());
            assert!(!release(&t, &state.1));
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
        principal: (&user).into(),
        region: "west",
        ..scope(&user)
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
    let fabric = t
        .router
        .primary_shard()
        .pool()
        .blob()
        .fabric()
        .unwrap()
        .clone();
    let spill = seed(&t, &e, &original, &fabric)?;
    // Lose the reply after Table delivery but before cell cleanup.
    let (d, p) = svc.queue_plan(&e, &s, &delete, &remove).unwrap();
    svc.publish(&s, &lease, &d, &p).unwrap();
    assert!(c.get_queue_by_url(&original.queue_url, "root").is_err());
    assert!(c.create_queue(&ordinary()).is_err());
    svc.publish_queue(&e, &s, &lease, &delete, &remove).unwrap();
    assert!(c.get_queue_by_pk_uncached_active(PK).unwrap().is_none());
    assert_empty_catalog(&t)?;
    assert_eq!(message_count(&t, &original)?, 0);
    spill.check(&fabric, false);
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

#[test]
fn forwarded_queue_guards_and_recovery_across_takeover() -> Result<()> {
    use contracts::stack_rpc::mutation::{Effect, EpochGuards, Kind, ServiceReply};
    let call = |t: &MicroStoreTableRouter,
                lease: &Lease,
                policy,
                resource,
                recover: bool,
                payload: u8|
     -> Result<ServiceReply> {
        let mut e = evaluation(lease, Kind::Queue);
        e.context.payload = [payload; 32];
        e.guards = EpochGuards::new(policy, resource, None, None, u64::MAX)?;
        if recover {
            recover_create(t, e)
        } else {
            forward(
                t,
                e,
                Effect::CreateQueue {
                    attributes: BTreeMap::new(),
                    tags: BTreeMap::new(),
                },
            )
        }
    };
    with_promotion(
        |t| {
            let lease = acquire(t, "first");
            let mut epochs = [None, None];
            for (index, spec) in [
                platform_specs::auth_policies_spec(),
                platform_specs::auth_resource_policies_spec(),
            ]
            .into_iter()
            .enumerate()
            {
                let bytes = 1u64.to_be_bytes();
                let table_id = t
                    .get_table_schema_by_name(&TableName::parse(&spec.name)?)?
                    .id;
                t.put_item(&PutItemReq {
                    table_id,
                    item: BTreeMap::from([
                        ("pk".into(), AttributeValue::S("meta".into())),
                        ("sk".into(), AttributeValue::S("epoch".into())),
                        ("val".into(), AttributeValue::B(bytes.to_vec())),
                        (
                            "rev".into(),
                            AttributeValue::B(model::ChunkId::from_bytes(&bytes).0.to_vec()),
                        ),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
                assert!(call(t, &lease, epochs[0], epochs[1], false, 1).is_err());
                epochs[index] = Some(1);
                assert!(matches!(
                    call(t, &lease, epochs[0], epochs[1], true, 1)?,
                    ServiceReply::Missing
                ));
                assert!(
                    catalog(t)
                        .get_queue_by_pk_uncached_active(PK)
                        .unwrap()
                        .is_none()
                );
            }
            let ServiceReply::Published(id) = call(t, &lease, Some(1), Some(1), false, 1)? else {
                panic!("expected publication")
            };
            let row = catalog(t).get_queue_by_pk(PK).unwrap();
            Ok((lease, id, row))
        },
        |t, state| {
            assert!(call(t, &state.0, Some(1), Some(1), true, 1).is_err());
            Ok(state)
        },
        |t, (lease, id, row)| {
            assert!(release(t, &lease));
            let next = acquire(t, "next");
            let publish = |l| call(t, l, Some(1), Some(1), false, 1);
            assert!(publish(&lease).is_err());
            assert!(matches!(publish(&next)?,ServiceReply::Published(retry) if retry==id));
            assert!(
                matches!(call(t,&next,Some(1),Some(1),true,1)?,ServiceReply::Recovered{incarnation,revision,binding:contracts::stack_rpc::mutation::LiveBinding::Queue{url,arn}} if incarnation==id && revision==row.revision && url==row.queue_url && arn==row.queue_arn)
            );
            assert!(call(t, &next, Some(1), Some(1), false, 2).is_err());
            assert_eq!(catalog(t).get_queue_by_pk(PK).unwrap(), row);
            Ok(())
        },
    )
}

#[test]
fn competing_queue_plans_cannot_adopt_or_publish_through_a_policy() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let lease = acquire(&t, "first");
    let e = engine(&t);
    let user = principal();
    let scope = scope(&user);
    let winner = intent();
    let mut delayed = winner.clone();
    delayed.operation_id = canonical_json_digest(&"second").unwrap();
    // Both plans observed absence. Commit the winner while the second plan is paused.
    let (d, participant) = svc.queue_plan(&e, &scope, &delayed, &create()).unwrap();
    let id = svc
        .publish_queue(&e, &scope, &lease, &winner, &create())
        .unwrap();
    assert!(svc.publish(&scope, &lease, &d, &participant).is_err());
    assert!(svc.lookup(&scope, &delayed).unwrap().is_none());
    assert_eq!(
        svc.publish_queue(&e, &scope, &lease, &winner, &create())
            .unwrap(),
        id
    );
    let c = catalog(&t);
    let before = c.get_queue_by_pk(PK).unwrap();
    let deny = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "sqs:SendMessage",
            "Resource": before.queue_arn
        }]
    });
    let policy = BTreeMap::from([("Policy".into(), deny.to_string())]);
    delayed.mutation = Mutation::Update(id.clone());
    let attrs = QueueChange::Attributes {
        revision: before.revision,
        attributes: policy.clone(),
    };
    assert!(
        svc.publish_queue(&e, &scope, &lease, &delayed, &attrs)
            .is_err()
    );
    assert_eq!(c.get_queue_by_pk(PK).unwrap(), before);
    c.set_queue_attributes(PK, &policy).unwrap();
    let protected = c.get_queue_by_pk(PK).unwrap();
    assert!(protected.policy.is_some());
    assert!(svc.recover_queue_create(&e, &scope, &winner).is_err());
    delayed.mutation = Mutation::Delete(id);
    assert!(
        svc.publish_queue(
            &e,
            &scope,
            &lease,
            &delayed,
            &QueueChange::Delete {
                revision: protected.revision
            }
        )
        .is_err()
    );
    assert!(svc.lookup(&scope, &delayed).unwrap().is_none());
    assert_eq!(c.get_queue_by_pk(PK).unwrap(), protected);
    Ok(())
}
