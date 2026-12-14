//! Test decision delivery independently of the protocol adapter. All three
//! conditional owner actions target the real resource policy table.
use super::*;
use contracts::containers::ownership::{BucketPolicy, PolicyPlan, PolicyWrite};

impl BucketPolicy for Fixture {
    fn authorize(&self, p: &Principal, c: &Container, action: &str) -> Result<()> {
        assert_eq!(p.namespace(), "acme");
        assert_eq!(c.name, "orders");
        assert!(matches!(
            action,
            contracts::iam_actions::s3::PUT_BUCKET_POLICY
                | contracts::iam_actions::s3::GET_BUCKET_POLICY
        ));
        Ok(())
    }
    fn actions(
        &self,
        source: OwnerSource,
        c: &Container,
        _: &Principal,
        write: &PolicyWrite,
    ) -> Result<PolicyPlan> {
        let table_id = owner_table(source)?;
        let id = c.bucket_instance_id();
        let put = |pk: &str, value: &str, guard| {
            let mut row = item(pk, value);
            row.insert("sk".into(), AttributeValue::S(c.name.clone()));
            TransactWriteAction::Put {
                table_id,
                item: row,
                condition: Some(guard),
            }
        };
        Ok(PolicyPlan::Publish(vec![
            put(
                "test",
                &id,
                ConditionExpr {
                    expression: "val = :old".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":old".into(),
                        AttributeValue::S(id.clone()),
                    )]),
                },
            ),
            put(
                "policy",
                write.document.as_deref().unwrap(),
                condition(None),
            ),
            put("epoch", "1", condition(None)),
        ]))
    }
}

fn request(id: &PhysicalId) -> (Intent, PolicyWrite) {
    let write = PolicyWrite {
        parent_id: id.0.clone(),
        expected_revision: None,
        document: Some("grant".into()),
    };
    (
        Intent {
            address: ResourceAddr::new(ResourceKind::BucketPolicy, "orders"),
            operation_id: canonical_json_digest(&"policy-create").unwrap(),
            digest: canonical_json_digest(&write).unwrap(),
            ..intent()
        },
        write,
    )
}

fn check(t: &MicroStoreTableRouter, live: bool) -> Result<()> {
    let id = t
        .get_table_schema_by_name(&TableName::parse(
            &platform_specs::auth_resource_policies_spec().name,
        )?)?
        .id;
    for (pk, val) in [("policy", "grant"), ("epoch", "1")] {
        let row = t
            .engine_for_table(id)?
            .engine()
            .get_settled_item(&GetItemReq {
                table_id: id,
                key: TableKey {
                    pk: KeyScalar::String(pk.into()),
                    ..owner_key()
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item;
        assert_eq!(
            row.map(|r| r["val"].clone()),
            live.then(|| AttributeValue::S(val.into()))
        );
    }
    Ok(())
}

fn interrupt(t: &MicroStoreTableRouter, crash: Option<bool>) -> Result<Option<Stopped>> {
    let cat = catalog(t)?;
    let tables = Arc::new(t.clone());
    let lease = acquire(t, "first");
    let principal = principal();
    let scope = scope(&principal);
    let id = cat
        .publish_bucket(tables.clone(), &scope, &lease, &intent(), &Fixture)
        .unwrap();
    let (i, write) = request(&id);
    let baseline = usage(t);
    let svc = StackPublicationService::new(tables.clone());
    let pause = Pause {
        owner: Buckets::plan_policy(&cat, tables, &scope, &i, &write, &Fixture)?,
        catalog: &cat,
        tables: t,
        fault: if let Some(commit) = crash {
            Fault::Crash(commit)
        } else {
            Fault::Equality(lease.clone())
        },
    };
    let d = pause.owner.descriptor()?;
    let publish = || svc.publish(&scope, &lease, d, &pause);
    if crash.is_some() {
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(publish));
        assert!(panic.unwrap_err().is::<Crash>());
        let p = pause.pending(None, 1)?.entries.remove(0);
        hidden(&cat, &p)?;
        assert!(check(t, true).is_err());
        return Ok(Some(Stopped { p, lease, baseline }));
    }
    assert!(publish().is_err());
    check(t, false)?;
    assert!(svc.lookup(&scope, &i).unwrap().is_none());
    assert!(pause.pending(None, 1)?.entries.is_empty());
    assert_eq!(cat.bucket("orders")?, dataset(d));
    assert_eq!(usage(t), baseline);
    Ok(None)
}

fn recover(t: &MicroStoreTableRouter, stopped: Stopped) -> Result<()> {
    let cat = catalog(t)?;
    let tables = Arc::new(t.clone());
    let svc = StackPublicationService::new(tables.clone());
    let owner = Buckets::recovery(&cat);
    let p = stopped.p;
    hidden(&cat, &p)?;
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    t.recover_decisions(&mut DecisionCursor {
        bucket: p.decision.bucket(),
        after: None,
    })?;
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    assert!(owner.pending(None, 1)?.entries.is_empty());
    check(t, true)?;
    let id = &p.descriptor.incarnation;
    assert_eq!(cat.bucket_instance("orders")?.id(), id.as_str());
    let principal = principal();
    let scope = scope(&principal);
    let (mut i, mut write) = request(id);
    assert!(release(t, &stopped.lease));
    let next = acquire(t, "next");
    for lease in [None, Some(&next)] {
        assert_eq!(
            cat.publish_policy(tables.clone(), &scope, lease, &i, &write, &Fixture)
                .unwrap()
                .as_ref(),
            Some(id)
        );
    }
    let other_region = Scope {
        principal: &principal,
        region: "west",
    };
    assert!(
        cat.publish_policy(tables.clone(), &other_region, None, &i, &write, &Fixture)
            .is_err()
    );
    let original = (i.clone(), write.clone());
    write.document = Some("different".into());
    i.digest = canonical_json_digest(&write).unwrap();
    assert!(
        cat.publish_policy(tables.clone(), &scope, Some(&next), &i, &write, &Fixture)
            .is_err()
    );
    check(t, true)?;
    // An ordinary retirement drops the durable stack binding. Neither a
    // lookup nor a fresh deployment lease may attach it to a reused name.
    let current = cat.bucket_instance("orders")?;
    cat.delete(Kind::Bucket, "orders", current.revision)?;
    cat.retire_all_until_done(64)?;
    no_residue(t, &p.descriptor, &stopped.baseline)?;
    let replacement = cat.create(ordinary())?;
    assert_ne!(replacement.bucket_instance(), current);
    for lease in [None, Some(&next)] {
        assert!(
            cat.publish_policy(
                tables.clone(),
                &scope,
                lease,
                &original.0,
                &original.1,
                &Fixture
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn policy_expiry_and_restart_before_ack() -> Result<()> {
    let dir = TempDir::new()?;
    let stopped = {
        let node = Node::open(dir.path())?;
        interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), Some(true))?.unwrap()
    };
    let node = Node::open(dir.path())?;
    recover(&node.tables(Arc::new(EmbeddedTableIdCatalog)), stopped)?;
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    assert!(interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), None)?.is_none());
    Ok(())
}

#[test]
fn policy_promotion_before_ack() -> Result<()> {
    with_promotion(
        |t| Ok(interrupt(t, Some(true))?.unwrap()),
        |_, s| Ok(s),
        recover,
    )
}

#[test]
fn undecided_policy_stays_fenced_until_abort() -> Result<()> {
    let dir = TempDir::new()?;
    let stopped = {
        let node = Node::open(dir.path())?;
        interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)), Some(false))?.unwrap()
    };
    let node = Node::open(dir.path())?;
    let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    t.decision_clock = Arc::new(Fixed(u64::MAX));
    let cat = catalog(&t)?;
    let owner = Buckets::recovery(&cat);
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let p = stopped.p;
    let principal = principal();
    let scope = scope(&principal);
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    hidden(&cat, &p)?;
    assert!(check(&t, false).is_err());
    assert!(svc.lookup(&scope, &p.descriptor.intent).is_err());
    t.recover_decisions(&mut DecisionCursor {
        bucket: p.decision.bucket(),
        after: None,
    })?;
    // The owner vote has been released, but projection still owes the
    // directory its parent. Ordinary lifecycle mutations remain fenced.
    hidden(&cat, &p)?;
    assert!(visible_owner(&t)?.is_some());
    check(&t, false)?;
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
    check(&t, false)?;
    assert!(svc.lookup(&scope, &p.descriptor.intent).unwrap().is_none());
    assert_eq!(cat.bucket("orders")?, dataset(&p.descriptor));
    assert!(owner.pending(None, 1)?.entries.is_empty());
    assert_eq!(usage(&t), stopped.baseline);
    Ok(())
}

// The agent cannot depend on auth or S3. Exercise the typed port with opaque
// images and the real conditional owner key, registry, quorum and decision log.
use contracts::containers::ownership::{BUCKET_OWNER_S3_PREFIX, PolicyClose, revision_condition};
use model::ChunkId;

struct HeldPolicy;

fn owner_image(table_id: TableId, before: Option<&[u8]>, after: &[u8]) -> TransactWriteAction {
    use AttributeValue::{B, S};
    let key = format!("{BUCKET_OWNER_S3_PREFIX}orders");
    TransactWriteAction::Put {
        table_id,
        item: Item::from([
            ("pk".into(), S("other".into())),
            ("sk".into(), S(key.clone())),
            ("full_key".into(), S(key)),
            ("key_bucket".into(), S("all".into())),
            ("val".into(), B(after.into())),
            ("rev".into(), B(ChunkId::from_bytes(after).0.to_vec())),
        ]),
        condition: Some(before.map_or_else(
            || condition(None),
            |value| revision_condition(ChunkId::from_bytes(value)),
        )),
    }
}

fn image_read(table_id: TableId) -> GetItemReq {
    GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String("other".into()),
            sk: Some(KeyScalar::String(format!("{BUCKET_OWNER_S3_PREFIX}orders"))),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

fn read_image(t: &MicroStoreTableRouter, id: TableId) -> Result<AttributeValue> {
    Ok(t.engine_for_table(id)?
        .engine()
        .get_settled_item(&image_read(id))?
        .item
        .unwrap()["val"]
        .clone())
}

impl BucketPolicy for HeldPolicy {
    fn authorize(&self, p: &Principal, c: &Container, action: &str) -> Result<()> {
        Fixture.authorize(p, c, action)
    }

    fn actions(
        &self,
        source: OwnerSource,
        c: &Container,
        p: &Principal,
        write: &PolicyWrite,
    ) -> Result<PolicyPlan> {
        let read = source.read.clone();
        let PolicyPlan::Publish(mut actions) = Fixture.actions(source, c, p, write)? else {
            unreachable!()
        };
        let table = actions[0].table_id();
        let row = read(&image_read(table))?.item.unwrap();
        let AttributeValue::B(value) = &row["val"] else {
            unreachable!()
        };
        match value.as_slice() {
            b"held" => Ok(PolicyPlan::Close(Box::new(PolicyClose::new(
                &c.name,
                c.bucket_instance(),
                ChunkId::from_bytes(value),
                owner_image(table, Some(value), b"closed"),
            )?))),
            b"closed" => Ok(PolicyPlan::Draining),
            b"acked" => {
                actions[0] = owner_image(table, Some(value), b"published");
                Ok(PolicyPlan::Publish(actions))
            }
            _ => panic!("a completed receipt must bypass planning"),
        }
    }
}

#[test]
fn policy_close_survives_promotion_and_replans_only_after_ack() -> Result<()> {
    use AttributeValue::B;
    let principal = principal();
    let scope = scope(&principal);
    with_promotion(
        |t| {
            let cat = catalog(t)?;
            let tables = Arc::new(t.clone());
            let stale = acquire(t, "old");
            let id = cat
                .publish_bucket(tables.clone(), &scope, &stale, &intent(), &Fixture)
                .unwrap();
            let (i, write) = request(&id);
            let table = t
                .get_table_schema_by_name(&TableName::parse(
                    &platform_specs::auth_resource_policies_spec().name,
                )?)?
                .id;
            t.transact_write(&TransactWriteReq::untokenized(vec![owner_image(
                table, None, b"held",
            )]))?;
            let publish =
                |lease| cat.publish_policy(tables.clone(), &scope, lease, &i, &write, &HeldPolicy);
            assert!(release(t, &stale));
            let lease = acquire(t, "next");
            assert!(publish(Some(&stale)).is_err());
            assert!(publish(None).unwrap().is_none());
            assert_eq!(read_image(t, table)?, B(b"held".to_vec()));
            let start = std::time::Instant::now();
            let err = publish(Some(&lease)).unwrap_err();
            println!("quorum close {:?}", start.elapsed());
            assert!(
                err.to_string()
                    .contains("bucket policy publication pending"),
                "{err}"
            );
            assert_eq!(read_image(t, table)?, B(b"closed".to_vec()));
            assert!(publish(None).unwrap().is_none());
            assert!(Buckets::recovery(&cat).pending(None, 1)?.entries.is_empty());
            check(t, false)?;
            Ok((id, table, lease))
        },
        |t, state| {
            assert!(read_image(t, state.1).is_err());
            Ok(state)
        },
        |t, (id, table, lease)| {
            let cat = catalog(t)?;
            let (i, write) = request(&id);
            let tables = Arc::new(t.clone());
            let publish =
                |lease| cat.publish_policy(tables.clone(), &scope, lease, &i, &write, &HeldPolicy);
            assert_eq!(read_image(t, table)?, B(b"closed".to_vec()));
            assert!(
                publish(Some(&lease))
                    .unwrap_err()
                    .to_string()
                    .contains("bucket policy publication pending")
            );
            assert!(publish(None).unwrap().is_none());
            check(t, false)?;
            let ack =
                TransactWriteReq::untokenized(vec![owner_image(table, Some(b"closed"), b"acked")]);
            t.transact_write(&ack)?;
            assert!(t.transact_write(&ack).is_err());
            let start = std::time::Instant::now();
            assert_eq!(publish(Some(&lease)).unwrap().as_ref(), Some(&id));
            println!("quorum publish {:?}", start.elapsed());
            assert_eq!(read_image(t, table)?, B(b"published".to_vec()));
            check(t, true)?;
            for l in [None, Some(&lease)] {
                assert_eq!(publish(l).unwrap().as_ref(), Some(&id));
            }
            assert_eq!(read_image(t, table)?, B(b"published".to_vec()));
            check(t, true)
        },
    )
}

#[test]
fn close_requires_exact_owner_key_instance_and_revision() -> Result<()> {
    let mut c = Container {
        kind: Kind::Bucket,
        name: "orders".into(),
        id: "orders".into(),
        dataset: 12,
        revision: 7,
        slot: 0,
        read_only: false,
        creation_token: Some(contracts::containers::bucket_creation_token("orders", 3, 1)),
    };
    let instance = c.bucket_instance();
    let guard = ChunkId::from_bytes(b"held");
    let valid = || owner_image(TableId(9), Some(b"held"), b"closed");
    let mut wrong = valid();
    let TransactWriteAction::Put { item, .. } = &mut wrong else {
        unreachable!()
    };
    item.insert(
        "sk".into(),
        AttributeValue::S(format!("{BUCKET_OWNER_S3_PREFIX}other")),
    );
    assert!(PolicyClose::new("orders", instance, guard, wrong).is_err());
    assert!(
        PolicyClose::new("orders", instance, ChunkId::from_bytes(b"changed"), valid()).is_err()
    );
    let close = PolicyClose::new("orders", instance, guard, valid())?;
    c.revision += 1;
    assert!(close.into_action(&c).is_err());
    Ok(())
}
