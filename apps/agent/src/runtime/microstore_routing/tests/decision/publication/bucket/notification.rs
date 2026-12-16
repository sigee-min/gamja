use super::*;
use contracts::notification::{BucketNotificationConfig, Document, FunctionNotificationRule};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

fn setup(t: &MicroStoreTableRouter) -> Result<(wire::Evaluated, Intent, BucketNotificationConfig)> {
    let lease = acquire(t, "first");
    let cat = catalog(t)?;
    let id = cat
        .publish_bucket(
            Arc::new(t.clone()),
            &scope(&principal()),
            &lease,
            &intent(),
            &Fixture,
        )
        .unwrap();
    let mut e = evaluation(&lease, wire::Kind::Trigger);
    let c = &mut e.context;
    c.operation_id = "aa".repeat(32);
    c.dependencies = [
        ("bucket".into(), id.0),
        ("bucketGeneration".into(), "1".into()),
    ]
    .into();
    c.expected_revision = Some(0);
    let cfg = BucketNotificationConfig {
        function_configurations: vec![FunctionNotificationRule {
            id: Some("stack:shop:orders".into()),
            function_arn: "arn:gamja:function:east:acme:function:process".into(),
            events: vec!["s3:ObjectCreated:Put".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    c.payload = model::ChunkId::from_bytes(&serde_json::to_vec(&cfg).unwrap()).0;
    let i = Intent {
        address: ResourceAddr::new(ResourceKind::Trigger, "orders"),
        operation_id: stack::engine::Digest(c.operation_id.clone()),
        digest: stack::engine::Digest(model::hex::encode(&c.intent_digest()?)),
        ..intent()
    };
    Ok((e, i, cfg))
}

fn watch(t: &MicroStoreTableRouter) -> Arc<AtomicUsize> {
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    t.attach_s3_notifications_hook(Arc::new(move || {
        count.fetch_add(1, SeqCst);
    }));
    n
}

#[test]
fn notification_stale_votes_never_publish() -> Result<()> {
    for race in ["lease", "replacement", "ordinary"] {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let t = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
        let (e, i, cfg) = setup(&t)?;
        let cat = catalog(&t)?;
        let svc = StackPublicationService::new(t.clone());
        let principal = principal();
        let scope = scope(&principal);
        let c = e.context;
        let plan = |c: &wire::MutationContext, cfg| {
            svc.bucket_owner(&cat).notification_plan(&scope, &i, c, cfg)
        };
        let mut stale = c.clone();
        stale
            .dependencies
            .insert("bucketGeneration".into(), "2".into());
        assert!(plan(&stale, cfg.clone()).is_err());
        for id in ["foreign", "stack:shop:orders"] {
            let mut other = cfg.clone();
            let mut rule = other.function_configurations[0].clone();
            rule.id = Some(id.into());
            other.function_configurations.push(rule);
            assert!(plan(&c, other).is_err());
        }
        let mut independent = BucketNotificationConfig::default();
        if race == "ordinary" {
            independent.queue_configurations.push(
                contracts::notification::BucketNotificationRule {
                    id: Some("external".into()),
                    queue_arn: "arn:gamja:sqs:east:acme:jobs".into(),
                    events: vec!["s3:ObjectCreated:*".into()],
                    ..Default::default()
                },
            );
            assert!(plan(&c, independent.clone()).is_err());
        }
        let owner = plan(&c, cfg)?;
        let d = owner.descriptor()?;
        let table_id = owner.actions(d)?[0].table_id();
        match race {
            "lease" => assert!(release(&t, &c.lease)),
            "replacement" => {
                cat.delete(
                    Kind::Bucket,
                    "orders",
                    cat.bucket_instance("orders")?.revision,
                )?;
                cat.retire_all_until_done(64)?;
                assert_ne!(
                    cat.create(ordinary())?.bucket_instance_id(),
                    c.dependencies["bucket"]
                );
            }
            _ => {
                let (item, condition) = Document::default().replace("orders", &independent)?;
                t.put_item(&PutItemReq {
                    table_id,
                    item,
                    condition: Some(condition),
                    return_values: ReturnValues::None,
                })?;
            }
        }
        let refreshes = watch(&t);
        assert!(svc.publish(&scope, &c.lease, d, &owner).is_err(), "{race}");
        assert!(svc.lookup(&scope, &i).unwrap().is_none());
        assert!(owner.pending(None, 1)?.entries.is_empty());
        let doc = Document::decode(t.get_item(&Document::read(table_id, "orders"))?.item)?;
        assert_eq!(doc.revision, u64::from(race == "ordinary"));
        assert_eq!(doc.config, independent);
        assert_eq!(refreshes.load(SeqCst), 0);
    }
    Ok(())
}

fn interrupt(t: &MicroStoreTableRouter) -> Result<Interrupted> {
    let (e, i, cfg) = setup(t)?;
    let cat = catalog(t)?;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let principal = principal();
    let scope = scope(&principal);
    let pause = Pause {
        owner: svc
            .bucket_owner(&cat)
            .notification_plan(&scope, &i, &e.context, cfg.clone())?,
        catalog: &cat,
        tables: t,
        fault: Fault::Crash(true),
    };
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.publish(
            &scope,
            &e.context.lease,
            pause.owner.descriptor().unwrap(),
            &pause,
        )
    }));
    assert!(crash.unwrap_err().is::<Crash>());
    Ok((pause.pending(None, 1)?.entries.remove(0), e, cfg))
}

type Interrupted = (Preparation, wire::Evaluated, BucketNotificationConfig);
fn replay(t: &MicroStoreTableRouter, (p, e, cfg): Interrupted) -> Result<()> {
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let cat = catalog(t)?;
    let owner = svc.bucket_owner(&cat);
    let refreshes = watch(t);
    t.recover_decisions(&mut DecisionCursor {
        bucket: p.decision.bucket(),
        after: None,
    })?;
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
    assert!(owner.pending(None, 1)?.entries.is_empty());
    assert_eq!(refreshes.load(SeqCst), 1);
    let table_id = t
        .get_table_schema_by_name(&TableName::parse(platform_specs::S3_NOTIFICATIONS_TABLE)?)?
        .id;
    let read = || Document::decode(t.get_item(&Document::read(table_id, "orders"))?.item);
    let doc = read()?;
    assert_eq!(doc.revision, 1);
    assert_eq!(doc.config.function_configurations.len(), 1);
    assert_eq!(
        doc.config.function_configurations[0].function_arn,
        cfg.function_configurations[0].function_arn
    );
    let (item, condition) = doc.replace("orders", &BucketNotificationConfig::default())?;
    t.put_item(&PutItemReq {
        table_id,
        item,
        condition: Some(condition),
        return_values: ReturnValues::None,
    })?;
    let before = refreshes.load(SeqCst);
    let mut changed = evaluation(&e.context.lease, wire::Kind::Trigger);
    changed.context = e.context.clone();
    changed.context.payload = model::ChunkId::from_bytes(
        &serde_json::to_vec(&BucketNotificationConfig::default()).unwrap(),
    )
    .0;
    assert!(forward(t, changed, wire::Effect::Notification(Box::default())).is_err());
    assert_eq!(refreshes.load(SeqCst), before);
    assert!(
        matches!(forward(t,e,wire::Effect::Notification(Box::new(cfg)))?,wire::ServiceReply::Published(id) if id==p.descriptor.incarnation.0)
    );
    assert_eq!(refreshes.load(SeqCst), before + 1);
    assert_eq!(read()?.revision, 2);
    assert_eq!(read()?.config, BucketNotificationConfig::default());
    Ok(())
}

#[test]
fn notification_restart_and_promotion_after_decision() -> Result<()> {
    let dir = TempDir::new()?;
    let state = {
        let node = Node::open(dir.path())?;
        interrupt(&node.tables(Arc::new(EmbeddedTableIdCatalog)))?
    };
    let node = Node::open(dir.path())?;
    replay(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state)?;
    with_promotion(interrupt, |_, state| Ok(state), replay)
}
