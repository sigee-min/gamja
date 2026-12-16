//! Four-store catalog and real decision delivery. The protocol adapter
//! supplies one conditional action through the ownership port.
use super::*;
use crate::catalog::{Catalog, bucket::Buckets};
use contracts::containers::{
    Container, Create, Directory, Kind, UploadActivity,
    ownership::{BucketOwnership, OwnerSource},
};
use contracts::slab::{ContentId, SlabId};

struct Fixture;
impl UploadActivity for Fixture {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

pub(super) fn catalog(t: &MicroStoreTableRouter) -> Result<Arc<Catalog>> {
    Catalog::open(
        t.router.primary_owner(),
        t.router.clone(),
        &toml::from_str("devices = []").unwrap(),
        None,
        Arc::new(Fixture),
    )
}

fn intent() -> Intent {
    Intent {
        address: ResourceAddr::new(ResourceKind::Bucket, "orders"),
        ..descriptor().intent
    }
}

fn ordinary() -> Create {
    Create {
        kind: Kind::Bucket,
        name: "orders".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    }
}

fn owner_key() -> TableKey {
    TableKey {
        pk: KeyScalar::String("test".into()),
        sk: Some(KeyScalar::String("orders".into())),
    }
}

fn owner_table(source: OwnerSource) -> Result<TableId> {
    Ok(source
        .schema
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![platform_specs::auth_resource_policies_spec()],
        })?
        .tables[0]
        .table_id)
}

impl BucketOwnership for Fixture {
    fn activate(
        &self,
        source: OwnerSource,
        c: &Container,
        account: &str,
    ) -> Result<(String, TransactWriteAction)> {
        assert_eq!(account, "acme");
        let mut row = item("test", &c.bucket_instance_id());
        row.insert("sk".into(), AttributeValue::S(c.name.clone()));
        Ok((
            contracts::containers::bucket_creation_token(&c.name, 1, 1),
            TransactWriteAction::Put {
                table_id: owner_table(source)?,
                item: row,
                condition: Some(condition(None)),
            },
        ))
    }
    fn remove(
        &self,
        source: OwnerSource,
        c: &Container,
        _: &str,
    ) -> Result<Vec<TransactWriteAction>> {
        Ok(vec![TransactWriteAction::Delete {
            table_id: owner_table(source)?,
            key: owner_key(),
            condition: Some(ConditionExpr {
                expression: "val = :old".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":old".into(),
                    AttributeValue::S(c.bucket_instance_id()),
                )]),
            }),
        }])
    }
}

fn visible_owner(t: &MicroStoreTableRouter) -> Result<Option<Item>> {
    let table_id = t
        .get_table_schema_by_name(&TableName::parse(
            &platform_specs::auth_resource_policies_spec().name,
        )?)?
        .id;
    Ok(t.engine_for_table(table_id)?
        .engine()
        .get_settled_item(&GetItemReq {
            table_id,
            key: owner_key(),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item)
}

static PAYLOAD: [u8; 128 * 1024] = [0x5a; 128 * 1024];

#[derive(Debug, PartialEq, Eq)]
struct Usage {
    live_bytes: u64,
    references: u64,
    extents: BTreeMap<SlabId, u64>,
}

// The four stores can share a slab fabric. Compare each view independently
// and ignore empty slabs left available for reuse.
fn usage(t: &MicroStoreTableRouter) -> BTreeMap<u32, Usage> {
    let content = ContentId::from_bytes(&PAYLOAD);
    let shards = t.router.shards();
    assert_eq!(shards.len(), 4);
    shards
        .iter()
        .map(|shard| {
            let blob = shard.pool().blob();
            let fabric = blob.fabric().unwrap();
            let cas = fabric.cas_index();
            let extents = fabric
                .directory()
                .list_slab_ids(None, usize::MAX)
                .into_iter()
                .chain([fabric.active_slab_id()])
                .filter_map(|id| {
                    cas.slab_live_extents(id)
                        .filter(|n| *n > 0)
                        .map(|n| (id, n))
                })
                .collect();
            (
                shard.shard_id,
                Usage {
                    live_bytes: cas.live_bytes(),
                    references: cas.refcount_of(content).unwrap_or_default(),
                    extents,
                },
            )
        })
        .collect()
}

fn no_residue(
    t: &MicroStoreTableRouter,
    d: &Descriptor,
    baseline: &BTreeMap<u32, Usage>,
) -> Result<()> {
    let ds = dataset(d);
    for shard in t.router.shards().iter() {
        let counts = shard.pool().dataset_residual_counts(ds)?;
        assert!(
            counts.is_zero(),
            "shard {} dataset {ds:?}: {counts:?}",
            shard.shard_id
        );
    }
    assert_eq!(&usage(t), baseline);
    let snap = t.router.primary_shard().read_snapshot().snapshot()?;
    for key in [
        "bucket/orders",
        "active/bucket/orders",
        "bucket-publication/orders",
        "bucket-binding/orders",
    ] {
        let full = [
            contracts::storage::CATALOG_PROTOCOL_KV_PREFIX,
            key.as_bytes(),
        ]
        .concat();
        assert!(snap.get_with(&full, |_| Ok(()))?.is_none(), "{key}");
    }
    Ok(())
}

fn dataset(d: &Descriptor) -> DatasetId {
    DatasetId(
        d.incarnation
            .as_str()
            .split_once(':')
            .unwrap()
            .0
            .parse()
            .unwrap(),
    )
}

fn hidden(cat: &Catalog, p: &Preparation) -> Result<()> {
    let ds = dataset(&p.descriptor);
    assert!(matches!(cat.bucket("orders"), Err(Error::NotFound)));
    assert!(cat.containers(Kind::Bucket)?.is_empty());
    assert!(cat.enter(ds).is_err());
    assert!(cat.create(ordinary()).is_err());
    if matches!(
        p.descriptor.intent.address.kind,
        ResourceKind::BucketPolicy | ResourceKind::Trigger | ResourceKind::AutoIndex
    ) && !cat.is_follower()
    {
        let contracts::containers::BucketLifecycle::Reserved(parent) =
            cat.bucket_lifecycle("orders")?
        else {
            panic!("prepared policy must preserve the lifecycle parent");
        };
        assert_eq!(
            parent.bucket_instance_id(),
            p.descriptor.incarnation.as_str()
        );
        assert!(cat.delete(Kind::Bucket, "orders", parent.revision).is_err());
        assert!(matches!(
            cat.bucket_lifecycle("orders")?,
            contracts::containers::BucketLifecycle::Reserved(_)
        ));
    }
    Ok(())
}

struct Pause<'a> {
    owner: Buckets<'a>,
    catalog: &'a Catalog,
    tables: &'a MicroStoreTableRouter,
    fault: Fault,
}

impl PublicationParticipant for Pause<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        self.owner.actions(d)
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        let pins = self.tables.router.pinned_route_count();
        self.owner.prepare(p)?;
        hidden(self.catalog, p)?;
        assert_eq!(pins, self.tables.router.pinned_route_count());
        if matches!(
            p.descriptor.intent.address.kind,
            ResourceKind::AutoIndex | ResourceKind::Trigger
        ) {
            assert!(
                visible_owner(self.tables)?.is_some()
                    || crate::catalog::bucket::owner_source(&Arc::new(self.tables.clone()))
                        .verified_owner(
                            "orders",
                            match self.catalog.bucket_lifecycle("orders")? {
                                contracts::containers::BucketLifecycle::Reserved(c) =>
                                    c.bucket_instance(),
                                _ => unreachable!(),
                            }
                        )?
                        .is_some()
            );
        } else {
            assert!(visible_owner(self.tables).is_err());
        }
        match &self.fault {
            Fault::Crash(commit) => {
                if *commit {
                    let resolver = MicroStoreTx2pcResolver(self.tables);
                    let r = record(resolver.decision(&DecisionRequest::Lookup(p.decision))?);
                    let decision =
                        record(resolver.decision(&decide(&r.reservation, Outcome::Commit))?);
                    assert_eq!(decision.decision, Some(Outcome::Commit));
                    assert!(decision.acknowledged.is_empty());
                }
                std::panic::panic_any(Crash)
            }
            Fault::Equality(l) => volume::transaction::DeadlineReceipt::set_test_clock(Arc::new(
                Fixed(l.expires_at_ms),
            )),
            _ => unreachable!(),
        }
        Ok(())
    }
    fn finalize(&self, p: &Preparation, o: Outcome) -> Result<()> {
        self.owner.finalize(p, o)
    }
    fn pending(&self, a: Option<&[u8]>, l: usize) -> Result<PendingPage> {
        self.owner.pending(a, l)
    }
    fn released(&self, d: &Descriptor, id: DecisionId) -> Result<bool> {
        self.owner.released(d, id)
    }
}

struct Stopped {
    p: Preparation,
    lease: Lease,
    baseline: BTreeMap<u32, Usage>,
}

fn stop(t: &MicroStoreTableRouter, commit: bool) -> Result<Stopped> {
    let baseline = usage(t);
    let lease = acquire(t, "first");
    let cat = catalog(t)?;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let principal = principal();
    let scope = scope(&principal);
    let pause = Pause {
        owner: Buckets::plan(
            &cat,
            Arc::new(t.clone()),
            &scope,
            &forwarded_intent(&lease, wire::Kind::Bucket, intent())?,
            &Fixture,
        )?,
        catalog: &cat,
        tables: t,
        fault: Fault::Crash(commit),
    };
    let d = pause.owner.descriptor()?;
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.publish(&scope, &lease, d, &pause)
    }));
    assert!(crash.unwrap_err().is::<Crash>());
    Ok(Stopped {
        p: pause.pending(None, 1)?.entries.remove(0),
        lease,
        baseline,
    })
}

fn resume(
    t: &MicroStoreTableRouter,
    Stopped { p, lease, baseline }: Stopped,
    commit: bool,
) -> Result<()> {
    let cat = catalog(t)?;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let owner = Buckets::recovery(&cat);
    hidden(&cat, &p)?;
    // No publication before delivery, even if the decision is known.
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    hidden(&cat, &p)?;
    t.recover_decisions(&mut DecisionCursor {
        bucket: p.decision.bucket(),
        after: None,
    })?;
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
    assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
    assert!(owner.pending(None, 1)?.entries.is_empty());
    let principal = principal();
    let scope = scope(&principal);
    let d = &p.descriptor;
    if !commit {
        assert!(visible_owner(t)?.is_none());
        assert_eq!(svc.lookup(&scope, &d.intent).unwrap(), None);
        no_residue(t, d, &baseline)?;
        let replacement = cat.create(ordinary())?;
        assert_ne!(replacement.bucket_instance_id(), d.incarnation.as_str());
        return Ok(());
    }
    let ds = cat.bucket("orders")?;
    assert_eq!(ds, dataset(d));
    assert_eq!(cat.containers(Kind::Bucket)?.len(), 1);
    assert_eq!(
        visible_owner(t)?.unwrap()["val"],
        AttributeValue::S(d.incarnation.0.clone())
    );
    assert!(release(t, &lease));
    let next = acquire(t, "next");
    let recover = || recover_create(t, evaluation(&next, wire::Kind::Bucket));
    assert!(
        matches!(recover()?,wire::ServiceReply::Recovered{incarnation,..} if incarnation==d.incarnation.0)
    );
    let publish = |i: &Intent| cat.publish_bucket(Arc::new(t.clone()), &scope, &next, i, &Fixture);
    assert_eq!(publish(&d.intent).unwrap(), d.incarnation);
    let mut wrong = d.intent.clone();
    wrong.digest = canonical_json_digest(&"replacement").unwrap();
    assert!(publish(&wrong).is_err());
    let delete = Intent {
        mutation: Mutation::Delete(d.incarnation.clone()),
        operation_id: canonical_json_digest(&"remove").unwrap(),
        ..d.intent.clone()
    };
    let objects = MicroStoreObjectRouter::new(t.router.clone());
    let planned = Buckets::plan(&cat, Arc::new(t.clone()), &scope, &delete, &Fixture)?;
    let before = usage(t);
    objects.put_object_bytes(ds, "file", &PAYLOAD, ObjectCondition::Missing, b"")?;
    let written = usage(t);
    assert!(
        written.iter().any(|(id, live)| {
            let old = &before[id];
            live.references > old.references
                && live.live_bytes > old.live_bytes
                && live.extents != old.extents
        }),
        "expected a new live payload extent: {written:?}"
    );
    assert!(
        svc.publish(&scope, &next, planned.descriptor()?, &planned)
            .is_err()
    );
    assert_eq!(cat.bucket("orders")?, ds);
    assert!(visible_owner(t)?.is_some());
    objects.delete_object(ds, "file", ObjectCondition::Any)?;
    assert_eq!(publish(&delete).unwrap(), d.incarnation);
    assert!(visible_owner(t)?.is_none());
    assert!(cat.bucket("orders").is_err());
    assert!(cat.enter(ds).is_err());
    cat.retire_all_until_done(64)?;
    no_residue(t, d, &baseline)?;
    let replacement = cat.create(ordinary())?;
    assert_ne!(replacement.dataset, ds.0);
    assert!(recover().is_err());
    assert_eq!(publish(&d.intent).unwrap(), d.incarnation);
    assert_eq!(publish(&delete).unwrap(), d.incarnation);
    let stale = Intent {
        operation_id: canonical_json_digest(&"stale").unwrap(),
        ..delete
    };
    assert!(publish(&stale).is_err());
    owner.finalize(&p, Outcome::Commit)?;
    assert_eq!(cat.bucket("orders")?, DatasetId(replacement.dataset));
    Ok(())
}

#[test]
fn bucket_promote_before_ack() -> Result<()> {
    with_promotion(|t| stop(t, true), |_, s| Ok(s), |t, s| resume(t, s, true))
}

#[test]
fn bucket_restart_before_or_after_decision() -> Result<()> {
    for commit in [false, true] {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            stop(&node.tables(Arc::new(EmbeddedTableIdCatalog)), commit)?
        };
        let node = Node::open(dir.path())?;
        let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        if !commit {
            t.decision_clock = Arc::new(Fixed(u64::MAX));
        }
        resume(&t, state, commit)?;
    }
    Ok(())
}

#[test]
fn bucket_expiry_aborts_without_receipt() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let baseline = usage(&t);
    let lease = acquire(&t, "first");
    let cat = catalog(&t)?;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let principal = principal();
    let scope = scope(&principal);
    let pause = Pause {
        owner: Buckets::plan(&cat, Arc::new(t.clone()), &scope, &intent(), &Fixture)?,
        catalog: &cat,
        tables: &t,
        fault: Fault::Equality(lease.clone()),
    };
    assert!(
        svc.publish(&scope, &lease, pause.owner.descriptor()?, &pause)
            .is_err()
    );
    assert!(cat.containers(Kind::Bucket)?.is_empty());
    assert!(visible_owner(&t)?.is_none());
    assert!(pause.pending(None, 1)?.entries.is_empty());
    assert!(svc.lookup(&scope, &intent()).unwrap().is_none());
    no_residue(&t, pause.owner.descriptor()?, &baseline)?;
    cat.create(ordinary())?;
    Ok(())
}

/// Defer delivery at publication, then keep failing the same bucket in
/// recovery. Use the real catalog index with a small page for wraparound.
struct Deferred<'a> {
    owner: Buckets<'a>,
    recovering: bool,
}
impl PublicationParticipant for Deferred<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        self.owner.actions(d)
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        self.owner.prepare(p)
    }
    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        assert_eq!(outcome, Outcome::Commit);
        if !self.recovering || p.descriptor.intent.name.as_str() == "alpha" {
            return Err(Error::backend_message("dataset cannot be pinned"));
        }
        self.owner.finalize(p, outcome)
    }
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        self.owner.pending(after, limit.min(2))
    }
    fn released(&self, d: &Descriptor, id: DecisionId) -> Result<bool> {
        self.owner.released(d, id)
    }
}

#[test]
fn failed_bucket_finalize_allows_page_progress_and_retries_on_wraparound() -> Result<()> {
    let dir = TempDir::new()?;
    let mut expected = BTreeMap::new();
    let node = Node::open(dir.path())?;
    let t = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let lease = acquire(&t, "first");
    let cat = catalog(&t)?;
    let svc = StackPublicationService::new(t.clone());
    let principal = principal();
    let scope = scope(&principal);
    for name in ["alpha", "beta", "gamma"] {
        let i = Intent {
            name: name.into(),
            address: ResourceAddr::new(ResourceKind::Bucket, name),
            operation_id: canonical_json_digest(&name).unwrap(),
            ..intent()
        };
        let deferred = Deferred {
            owner: Buckets::plan(&cat, t.clone(), &scope, &i, &Fixture)?,
            recovering: false,
        };
        let d = deferred.owner.descriptor()?;
        expected.insert(name, d.incarnation.clone());
        assert!(svc.publish(&scope, &lease, d, &deferred).is_err());
        assert_eq!(svc.lookup(&scope, &i).unwrap(), Some(d.incarnation.clone()));
    }
    let recovery = Deferred {
        owner: Buckets::recovery(&cat),
        recovering: true,
    };
    let failed = recovery.pending(None, 1)?.entries;
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].descriptor.incarnation, expected["alpha"]);
    let mut cursor = None;
    assert!(svc.reconcile(&recovery, &mut cursor).is_err());
    assert!(cursor.is_some());
    assert!(matches!(cat.bucket("alpha"), Err(Error::NotFound)));
    cat.bucket("beta")?;
    assert!(matches!(cat.bucket("gamma"), Err(Error::NotFound)));
    assert_eq!(svc.reconcile(&recovery, &mut cursor).unwrap(), 1);
    assert!(cursor.is_none());
    cat.bucket("gamma")?;
    // A second failure after wraparound leaves only the original work.
    assert!(svc.reconcile(&recovery, &mut cursor).is_err());
    assert!(cursor.is_none());
    assert_eq!(recovery.pending(None, 2)?.entries, failed);
    drop((svc, cat, t, node));

    // Lose the in-memory cursor, restore the owner, then reopen once more
    // to prove delivery was durable and no other projection ran twice.
    for remaining in [1, 0] {
        let node = Node::open(dir.path())?;
        let t = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
        let cat = catalog(&t)?;
        let svc = StackPublicationService::new(t);
        let owner = Buckets::recovery(&cat);
        let pending = owner.pending(None, 2)?;
        assert_eq!(pending.entries, failed[..remaining]);
        assert!(pending.next.is_none());
        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), remaining);
        assert!(owner.pending(None, 2)?.entries.is_empty());
        let active = cat.containers(Kind::Bucket)?;
        assert_eq!(active.len(), expected.len());
        for (name, id) in &expected {
            assert_eq!(cat.bucket_instance(name)?.id(), id.as_str());
        }
    }
    Ok(())
}

mod policy;

fn commit_index_intent(t: &MicroStoreTableRouter, delete: bool, enabled: bool) -> Result<Vec<u8>> {
    use wire::{Effect, ServiceReply};
    let rpc = crate::table_runtime::AgentAutoRagRpc::new(Arc::new(t.clone()));
    let runtime = rpc.authority_engine()?;
    let status = || runtime.auto_rag().get_bucket_auto_index("orders");
    let lease = acquire(t, "first");
    let principal = principal();
    let scope = scope(&principal);
    let cat = catalog(t)?;
    let id = cat
        .publish_bucket(Arc::new(t.clone()), &scope, &lease, &intent(), &Fixture)
        .unwrap();
    let create = |op: &str| -> Result<_> {
        let mut e = evaluation(&lease, wire::Kind::AutoIndex);
        e.context.operation_id = op.repeat(32);
        e.context.dependencies.insert("bucket".into(), id.0.clone());
        e.context.dependencies.insert(
            "bucketGeneration".into(),
            cat.bucket_instance("orders")?.owner_generation.to_string(),
        );
        let mut req: contracts::auto_rag::PutBucketAutoIndexReq =
            serde_json::from_str(r#"{"bucket":"orders","enabled":true}"#).unwrap();
        req.enabled = enabled;
        e.context.payload = model::ChunkId::from_bytes(&serde_json::to_vec(&req).unwrap()).0;
        Ok((e, req))
    };
    let (create_call, req) = create("51")?;
    assert!(
        matches!(forward(t,create_call,Effect::AutoIndex(Box::new(req)))?,ServiceReply::Published(found) if found==id.0)
    );
    assert!(matches!(
        recover_create(t, create("51")?.0)?,
        ServiceReply::Recovered { revision: 1, .. }
    ));
    let initial = status()?;
    assert_eq!(initial.revision, 1);
    assert_eq!(initial.enabled, enabled);
    let table =
        || t.get_table_schema_by_name(&contracts::table::TableName::parse(&initial.target_table)?);
    let job = || {
        runtime
            .auto_rag()
            .with_index_owner(false, |w| w.get_bucket_job("orders"))
    };
    let first_job = job()?;
    assert_eq!(first_job.is_some(), enabled);
    if let Some(j) = &first_job {
        assert_eq!(table()?.id, j.active_table_id);
        assert!(j.owned);
    } else {
        assert!(matches!(table(), Err(Error::NotFound)));
    }
    let (mut e, mut req) = create("52")?;
    let c = &mut e.context;
    c.dependencies.insert(
        "incarnation".into(),
        initial.incarnation.unwrap().to_string(),
    );
    c.expected_revision = Some(initial.revision);
    let effect = if delete {
        c.action = wire::Action::Delete(id.0.clone());
        c.payload = model::ChunkId::from_bytes(b"").0;
        Effect::Delete
    } else {
        c.action = wire::Action::Update(id.0.clone());
        req.include_prefixes = Some(vec!["docs/".into()]);
        c.payload = model::ChunkId::from_bytes(&serde_json::to_vec(&req).unwrap()).0;
        Effect::AutoIndex(Box::new(req))
    };
    let bytes = serde_json::to_vec(&(&e, &effect)).unwrap();
    let (mut foreign, other): (wire::Evaluated, wire::Effect) =
        serde_json::from_slice(&bytes).unwrap();
    foreign.context.logical = "unrelated".into();
    foreign.context.operation_id = "55".repeat(32);
    assert!(matches!(
        forward(t, foreign, other),
        Err(Error::Unauthorized)
    ));
    assert_eq!(status()?, initial);
    assert!(matches!(forward(t,e,effect)?,ServiceReply::Published(found) if found==id.0));
    if delete {
        assert_eq!(status()?.revision, 0);
        assert!(job()?.is_none());
        assert!(matches!(table(), Err(Error::NotFound)));
        let (replacement, req) = create("53")?;
        forward(t, replacement, Effect::AutoIndex(Box::new(req)))?;
        assert_ne!(status()?.incarnation, initial.incarnation);
    } else {
        assert_eq!(status()?.revision, 2);
        assert_eq!(job()?, first_job);
        assert_eq!(status()?.include_prefixes, ["docs/"]);
    }
    let (mut stale, effect): (wire::Evaluated, wire::Effect) =
        serde_json::from_slice(&bytes).unwrap();
    stale.context.operation_id = "54".repeat(32);
    assert!(forward(t, stale, effect).is_err());
    Ok(bytes)
}

fn replay_index_intent(t: &MicroStoreTableRouter, bytes: Vec<u8>) -> Result<()> {
    let original = || serde_json::from_slice::<(wire::Evaluated, wire::Effect)>(&bytes).unwrap();
    let (e, effect) = original();
    assert!(release(t, &e.context.lease));
    let lease = acquire(t, "takeover");
    assert!(forward(t, e, effect).is_err());
    let retry = || {
        let (mut e, effect) = original();
        e.context.lease = lease.clone();
        (e, effect)
    };
    let generations = || {
        t.router
            .shards()
            .iter()
            .map(|s| {
                // A lease write can still be in the approval journal when its RPC
                // returns. Compare fully checkpointed cuts on both sides of replay.
                s.runtime().settle_all_pending_objects()?;
                s.pool().raw_store().generation()
            })
            .collect::<Result<Vec<_>>>()
    };
    let before = generations()?;
    assert_eq!(before.len(), 4);
    for _ in 0..2 {
        let (e, effect) = retry();
        let expected = e.context.dependencies["bucket"].clone();
        assert!(matches!(forward(t,e,effect)?,wire::ServiceReply::Published(id) if id == expected));
    }
    let (mut changed, effect) = retry();
    changed.context.expected_revision = Some(4);
    assert!(forward(t, changed, effect).is_err());
    let (mut e, effect) = retry();
    e.context.dependencies.insert(
        "incarnation".into(),
        contracts::Ulid::from_parts(2, 3, 5).to_string(),
    );
    assert!(forward(t, e, effect).is_err());
    assert_eq!(generations()?, before);
    Ok(())
}

#[test]
fn auto_index_receipt_replay_after_promotion() -> Result<()> {
    for delete in [false, true] {
        with_promotion(
            |t| commit_index_intent(t, delete, true),
            |t, state| {
                let (e, effect) = serde_json::from_slice(&state).unwrap();
                assert!(forward(t, e, effect).is_err());
                Ok(state)
            },
            replay_index_intent,
        )?;
    }
    Ok(())
}
#[test]
fn auto_index_receipt_replay_after_restart() -> Result<()> {
    for (delete, enabled) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = TempDir::new()?;
        let state = {
            let node = Node::open(dir.path())?;
            commit_index_intent(
                &node.tables(Arc::new(EmbeddedTableIdCatalog)),
                delete,
                enabled,
            )?
        };
        let node = Node::open(dir.path())?;
        replay_index_intent(&node.tables(Arc::new(EmbeddedTableIdCatalog)), state)?;
    }
    Ok(())
}

use crate::catalog::bucket::{CUT, Cut};

fn adopted_parent(t: &MicroStoreTableRouter, cat: &Catalog, lease: &Lease) -> Result<PhysicalId> {
    use stack::engine::{DeletionPolicy, JournalEntry};
    let token = contracts::containers::bucket_creation_token("orders", 7, 2);
    let bucket = cat.create(Create {
        creation_token: Some(token.clone()),
        ..ordinary()
    })?;
    let id = PhysicalId(bucket.bucket_instance_id());
    let row = serde_json::json!({
        "bucket":"orders", "owner_namespace":"acme", "bucket_id":id.0,
        "creation_token":token, "generation":7, "state":"active", "created_at":1,
    });
    t.put_item(&PutItemReq {
        table_id: owner_table(crate::catalog::bucket::owner_source(&Arc::new(t.clone())))?,
        item: [
            ("pk".into(), AttributeValue::S("other".into())),
            (
                "sk".into(),
                AttributeValue::S(contracts::containers::ownership::bucket_owner_s3_key(
                    "orders",
                )),
            ),
            (
                "val".into(),
                AttributeValue::B(serde_json::to_vec(&row).unwrap()),
            ),
        ]
        .into(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let i = intent();
    Service::new(Arc::new(t.clone()))
        .handle(Request {
            target: i.target,
            op: Operation::Journal {
                lease: lease.clone(),
                entries: vec![JournalEntry::Committed {
                    addr: i.address,
                    physical: i.name,
                    id: id.clone(),
                    digest: i.digest,
                    context: serde_json::Value::Null,
                    adopted: true,
                    deletion: DeletionPolicy::Retain,
                    deps: vec![],
                    bindings: vec![],
                }],
            },
        })
        .unwrap();
    Ok(id)
}

fn index_create(
    cat: &Catalog,
    lease: &Lease,
    req: &contracts::auto_rag::PutBucketAutoIndexReq,
) -> Result<(wire::Evaluated, Intent)> {
    let mut e = evaluation(lease, wire::Kind::AutoIndex);
    let c = &mut e.context;
    c.operation_id = "61".repeat(32);
    let instance = cat.bucket_instance("orders")?;
    c.dependencies.insert("bucket".into(), instance.id());
    c.dependencies.insert(
        "bucketGeneration".into(),
        instance.owner_generation.to_string(),
    );
    c.payload = model::ChunkId::from_bytes(&serde_json::to_vec(req).unwrap()).0;
    let i = Intent {
        address: ResourceAddr::new(ResourceKind::AutoIndex, "orders"),
        operation_id: stack::engine::Digest(c.operation_id.clone()),
        digest: stack::engine::Digest(model::hex::encode(&c.intent_digest()?)),
        ..intent()
    };
    Ok((e, i))
}

#[test]
fn auto_index_adoption_cannot_cross_replacement_or_orphaning() -> Result<()> {
    for replace in [false, true] {
        let dir = TempDir::new()?;
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let cat = catalog(&t)?;
        let lease = acquire(&t, "first");
        let id = adopted_parent(&t, &cat, &lease)?;
        let principal = principal();
        let scope = scope(&principal);
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        let req = serde_json::from_str(r#"{"bucket":"orders","enabled":true}"#).unwrap();
        let (e, i) = index_create(&cat, &lease, &req)?;
        let planned = svc
            .bucket_owner(&cat)
            .index_plan(&scope, &i, &e.context, Some(&req))?;
        if replace {
            cat.delete(
                Kind::Bucket,
                "orders",
                cat.bucket_instance("orders")?.revision,
            )?;
            cat.retire_all_until_done(64)?;
            let next = cat.create(Create {
                creation_token: Some(contracts::containers::bucket_creation_token("orders", 8, 3)),
                ..ordinary()
            })?;
            assert_ne!(next.bucket_instance_id(), id.0);
        } else {
            Service::new(Arc::new(t.clone()))
                .handle(Request {
                    target: i.target.clone(),
                    op: Operation::Journal {
                        lease: lease.clone(),
                        entries: vec![stack::engine::JournalEntry::Removed {
                            addr: intent().address,
                        }],
                    },
                })
                .unwrap();
        }
        assert!(
            svc.publish(&scope, &lease, planned.descriptor()?, &planned)
                .is_err()
        );
        assert!(planned.pending(None, 1)?.entries.is_empty());
        assert_eq!(
            t.metadata_authority_engine()?
                .auto_rag()
                .get_bucket_auto_index("orders")?
                .revision,
            0
        );
        assert!(!has_binding(&t)?);
    }
    Ok(())
}

fn has_binding(t: &MicroStoreTableRouter) -> Result<bool> {
    let snap = t.router.primary_shard().read_snapshot().snapshot()?;
    let key = [
        contracts::storage::CATALOG_PROTOCOL_KV_PREFIX,
        b"bucket-binding/orders",
    ]
    .concat();
    Ok(snap.get_with(&key, |_| Ok(()))?.is_some())
}

fn interrupt_index(
    t: &MicroStoreTableRouter,
    commit: bool,
    cut: Option<Cut>,
    adopted: bool,
) -> Result<(Preparation, Lease)> {
    let principal = principal();
    let scope = scope(&principal);
    let req: contracts::auto_rag::PutBucketAutoIndexReq =
        serde_json::from_str(r#"{"bucket":"orders","enabled":true}"#).unwrap();
    let cat = catalog(t)?;
    let lease = acquire(t, "first");
    let tables = Arc::new(t.clone());
    if adopted {
        adopted_parent(t, &cat, &lease)?;
    } else {
        cat.publish_bucket(tables.clone(), &scope, &lease, &intent(), &Fixture)
            .unwrap();
    }
    let svc = StackPublicationService::new(tables);
    let (e, i) = index_create(&cat, &lease, &req)?;
    let pause = Pause {
        owner: svc
            .bucket_owner(&cat)
            .index_plan(&scope, &i, &e.context, Some(&req))?,
        catalog: &cat,
        tables: t,
        fault: Fault::Crash(commit),
    };
    let d = pause.owner.descriptor()?;
    let early = cut.filter(|v| matches!(v, Cut::Parent | Cut::Image));
    CUT.set(early);
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.publish(&scope, &lease, d, &pause)
    }));
    let failure = crash.unwrap_err();
    if let Some(point) = early {
        assert_eq!(failure.downcast_ref::<Cut>(), Some(&point));
    } else {
        assert!(failure.is::<Crash>());
    }
    let runtime = t.metadata_authority_engine()?;
    assert_eq!(
        runtime.auto_rag().get_bucket_auto_index("orders")?.revision,
        0
    );
    if cut != Some(Cut::Parent) {
        assert!(runtime.auto_rag().put_bucket_auto_index(&req).is_err());
    }
    assert!(
        runtime
            .auto_rag()
            .with_index_owner(false, |w| w.get_bucket_job("orders"))?
            .is_none()
    );
    Ok((pause.pending(None, 1)?.entries.remove(0), lease))
}

fn interrupt_projection(t: &MicroStoreTableRouter, p: &Preparation, point: Cut) -> Result<()> {
    let cat = catalog(t)?;
    let svc = StackPublicationService::new(Arc::new(t.clone()));
    let owner = svc.bucket_owner(&cat);
    t.recover_decisions(&mut DecisionCursor {
        bucket: p.decision.bucket(),
        after: None,
    })?;
    CUT.set(Some(point));
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        svc.reconcile(&owner, &mut None)
    }))
    .unwrap_err();
    assert_eq!(failure.downcast_ref::<Cut>(), Some(&point));
    hidden(&cat, p)?;
    let runtime = t.metadata_authority_engine()?;
    let rag = runtime.auto_rag();
    if matches!(point, Cut::Installed | Cut::Projected) {
        let name = contracts::auto_rag::default_bucket_auto_index_table("orders")?;
        assert!(
            t.get_table_schema_by_name(&contracts::table::TableName::parse(&name)?)
                .is_err()
        );
    }
    if point == Cut::Projected {
        assert!(rag.get_bucket_auto_index("orders").is_err());
        assert!(
            rag.with_index_owner(false, |w| w.get_bucket_job("orders"))
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn auto_index_promotion_completes_interrupted_projection() -> Result<()> {
    with_promotion(
        |t| {
            let (p, _) = interrupt_index(t, true, None, false)?;
            interrupt_projection(t, &p, Cut::Projected)?;
            Ok(p)
        },
        |t, p| {
            let cat = catalog(t)?;
            let svc = StackPublicationService::new(Arc::new(t.clone()));
            let owner = svc.bucket_owner(&cat);
            assert!(owner.finalize(&p, Outcome::Commit).is_err());
            assert_eq!(owner.pending(None, 1)?.entries, vec![p.clone()]);
            Ok(p)
        },
        |t, p| {
            let cat = catalog(t)?;
            let svc = StackPublicationService::new(Arc::new(t.clone()));
            let owner = svc.bucket_owner(&cat);
            assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
            assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
            assert!(owner.pending(None, 1)?.entries.is_empty());
            let rt = t.metadata_authority_engine()?;
            let rag = rt.auto_rag();
            let status = rag.get_bucket_auto_index("orders")?;
            assert!(status.enabled);
            assert_eq!(status.revision, 1);
            let job = rag
                .with_index_owner(false, |w| w.get_bucket_job("orders"))?
                .unwrap();
            assert_eq!(
                t.get_table_schema(job.active_table_id)?.name,
                status.target_table
            );
            assert_eq!(
                svc.lookup(&scope(&principal()), &p.descriptor.intent)
                    .unwrap(),
                Some(p.descriptor.incarnation)
            );
            Ok(())
        },
    )
}

#[test]
fn auto_index_startup_refresh_isolates_projected_bucket_before_recovery() -> Result<()> {
    use crate::{runtime::S3EventSubscriberRegistry, table_runtime::AgentAutoRagRpc};
    let dir = TempDir::new()?;
    {
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let rpc = AgentAutoRagRpc::new(Arc::new(t.clone()));
        let runtime = rpc.authority_engine()?;
        let cat = catalog(&t)?;
        // This catalog uses Fixture's ownership adapter, not the IAM wire table.
        // Bind both policies to their actual catalog instances before the crash.
        struct Source(Arc<Catalog>);
        impl crate::table_runtime::AutoRagObjectReader for Source {
            fn verified_owner(
                &self,
                bucket: &str,
            ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
                Ok(Some(("acme".into(), self.0.bucket_instance(bucket)?)))
            }
            fn authority(self: Arc<Self>) -> Option<Arc<dyn ::table::auto_rag::SourceAuthority>> {
                Some(self)
            }
            fn read_object(
                &self,
                _: &str,
                _: &str,
                _: Option<DatasetId>,
                _: u64,
            ) -> Result<Option<Vec<u8>>> {
                panic!("unexpected object read")
            }
        }
        impl ::table::auto_rag::SourceAuthority for Source {
            fn dataset(&self, bucket: &str) -> Result<DatasetId> {
                self.0.bucket(bucket)
            }
            fn head(&self, _: DatasetId, _: &str) -> Result<Option<model::ObjectInfo>> {
                panic!("unexpected object lookup")
            }
            fn read(&self, _: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
                panic!("unexpected object read")
            }
        }
        runtime
            .auto_rag()
            .attach_object_reader(Arc::new(Source(cat.clone())));
        let (p, _) = interrupt_index(&t, true, None, false)?;
        interrupt_projection(&t, &p, Cut::Projected)?;
        cat.create(Create {
            name: "invoices".into(),
            creation_token: Some(contracts::containers::bucket_creation_token(
                "invoices", 1, 1,
            )),
            ..ordinary()
        })?;
        runtime.auto_rag().put_bucket_auto_index(
            &serde_json::from_str(r#"{"bucket":"invoices","enabled":true}"#).unwrap(),
        )?;
    }
    let node = Node::open(dir.path())?;
    let t = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let cat = catalog(&t)?;
    let rpc = Arc::new(AgentAutoRagRpc::new(t.clone()));
    let registry = S3EventSubscriberRegistry::new(
        cat.clone(),
        contracts::table::PlatformTableClient::from_unified(t.clone()),
        rpc.clone(),
        false,
    );
    // Startup hydrates subscribers before spawning publication recovery.
    registry.refresh()?;
    let runtime = rpc.authority_engine()?;
    let rag = runtime.auto_rag();
    let jobs = || rag.with_index_owner(false, |w| w.list_bucket_jobs());
    let visible = jobs()?;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].policy_id, "bucket.invoices");
    assert!(
        registry
            .bucket_config("invoices")?
            .unwrap()
            .matches_auto_rag_key("invoice.txt")
    );
    assert!(!rpc.enabled_policy_filters()?.contains_key("orders"));
    assert!(matches!(
        rag.get_policy("bucket.orders"),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        rag.with_index_owner(false, |w| w.get_bucket_job("orders")),
        Err(Error::Conflict(_))
    ));
    let svc = StackPublicationService::new(t);
    assert_eq!(
        svc.reconcile(&svc.bucket_owner(&cat), &mut None).unwrap(),
        1
    );
    registry.refresh()?;
    assert_eq!(jobs()?.len(), 2);
    for bucket in ["invoices", "orders"] {
        assert!(
            registry
                .bucket_config(bucket)?
                .unwrap()
                .matches_auto_rag_key("invoice.txt")
        );
    }
    Ok(())
}

#[test]
fn auto_index_restart_before_or_after_decision() -> Result<()> {
    for (commit, cut, adopted) in [
        (false, None),
        (true, None),
        (false, Some(Cut::Parent)),
        (false, Some(Cut::Image)),
        (true, Some(Cut::Installed)),
        (true, Some(Cut::Projected)),
        (true, Some(Cut::Released)),
        (true, Some(Cut::Settled)),
    ]
    .into_iter()
    .flat_map(|(commit, cut)| [false, true].map(|adopted| (commit, cut, adopted)))
    {
        let dir = TempDir::new()?;
        let principal = principal();
        let scope = scope(&principal);
        let req: contracts::auto_rag::PutBucketAutoIndexReq =
            serde_json::from_str(r#"{"bucket":"orders","enabled":true}"#).unwrap();
        let (p, lease) = {
            let node = Node::open(dir.path())?;
            let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
            interrupt_index(&t, commit, cut, adopted)?
        };
        if let Some(point) = cut.filter(|_| commit) {
            let node = Node::open(dir.path())?;
            interrupt_projection(&node.tables(Arc::new(EmbeddedTableIdCatalog)), &p, point)?;
        }
        let node = Node::open(dir.path())?;
        let mut t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        if !commit {
            t.decision_clock = Arc::new(Fixed(u64::MAX));
        }
        let cat = catalog(&t)?;
        let svc = StackPublicationService::new(Arc::new(t.clone()));
        let owner = svc.bucket_owner(&cat);
        hidden(&cat, &p)?;
        if !(commit && cut.is_some()) {
            assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
        }
        t.recover_decisions(&mut DecisionCursor {
            bucket: p.decision.bucket(),
            after: None,
        })?;
        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 1);
        assert_eq!(svc.reconcile(&owner, &mut None).unwrap(), 0);
        assert!(owner.pending(None, 1)?.entries.is_empty());
        assert_eq!(cat.bucket("orders")?, dataset(&p.descriptor));
        assert_eq!(
            svc.lookup(&scope, &p.descriptor.intent).unwrap().is_some(),
            commit
        );
        if adopted {
            let d = &p.descriptor;
            assert_eq!(has_binding(&t)?, commit);
            if commit {
                let (e, i) = index_create(&cat, &lease, &req)?;
                let wrong = Scope {
                    region: "west",
                    ..super::scope(&principal)
                };
                assert!(matches!(
                    svc.bucket_owner(&cat)
                        .index_plan(&wrong, &i, &e.context, Some(&req)),
                    Err(Error::Unauthorized)
                ));
                assert!(
                    matches!(forward(&t,e,wire::Effect::AutoIndex(Box::new(req.clone())))?,wire::ServiceReply::Published(id) if id==d.incarnation.0)
                );
            }
        }
        let runtime = t.metadata_authority_engine()?;
        let rag = runtime.auto_rag();
        assert_eq!(
            rag.get_bucket_auto_index("orders")?.revision,
            u64::from(commit)
        );
        assert_eq!(
            rag.put_bucket_auto_index(&req)?.revision,
            u64::from(commit) + 1
        );
    }
    Ok(())
}

#[test]
fn auto_index_disable_retains_data_and_delete_requires_exclusive_ownership() -> Result<()> {
    use contracts::auto_rag::{AutoRagEventKind, AutoRagObjectEvent};
    use wire::{Action, Effect, ServiceReply};
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let rpc = crate::table_runtime::AgentAutoRagRpc::new(Arc::new(t.clone()));
    let runtime = rpc.authority_engine()?;
    let rag = runtime.auto_rag();
    let baseline = usage(&t);
    let bytes = commit_index_intent(&t, false, true)?;
    let (mut call, Effect::AutoIndex(mut req)) =
        serde_json::from_slice::<(wire::Evaluated, Effect)>(&bytes).unwrap()
    else {
        panic!("expected update")
    };
    let status = || rag.get_bucket_auto_index("orders");
    let current = status()?;
    let policy = rag.get_policy(&current.policy_id)?.unwrap();
    let worker = rag.with_index_owner(false, |w| Ok(w.clone()))?;
    let job = worker.get_bucket_job("orders")?.unwrap();
    let table = || t.get_table_schema(job.active_table_id);
    let schema = table()?;
    let event = AutoRagObjectEvent {
        event_id: "put-1".into(),
        kind: AutoRagEventKind::Put,
        bucket: "orders".into(),
        object_key: "docs/one.txt".into(),
        etag: Some("v1".into()),
        content_type: Some("text/plain".into()),
        timestamp_ms: 123,
        payload: Some(b"customer orders".to_vec()),
        source_chunks: None,
    };
    let result = worker.process_event_for_generation(
        &policy,
        &event,
        Some(schema.id),
        job.active_generation,
        false,
    )?;
    assert!(result.succeeded && result.indexed_chunks > 0);
    let manifest = || {
        worker.get_index_record_for_generation(
            &current.policy_id,
            job.active_generation,
            "orders",
            &event.object_key,
        )
    };
    let indexed = manifest()?.unwrap();
    req.enabled = false;
    call.context.expected_revision = Some(current.revision);
    call.context.operation_id = "71".repeat(32);
    call.context.payload = model::ChunkId::from_bytes(&serde_json::to_vec(&req).unwrap()).0;
    let submit = |e: &wire::Evaluated, effect| {
        forward(
            &t,
            serde_json::from_slice(&serde_json::to_vec(e).unwrap()).unwrap(),
            effect,
        )
    };
    assert!(matches!(
        submit(&call, Effect::AutoIndex(req))?,
        ServiceReply::Published(_)
    ));
    let disabled = status()?;
    assert!(!disabled.enabled);
    assert_eq!(disabled.revision, current.revision + 1);
    assert_eq!(disabled.incarnation, current.incarnation);
    assert_eq!(table()?, schema);
    assert_eq!(manifest()?, Some(indexed.clone()));
    assert_eq!(worker.get_bucket_job("orders")?, Some(job.clone()));
    call.context.action = Action::Delete(call.context.dependencies["bucket"].clone());
    call.context.operation_id = "72".repeat(32);
    call.context.payload = model::ChunkId::from_bytes(b"").0;
    assert!(submit(&call, Effect::Delete).is_err());
    call.context.expected_revision = Some(disabled.revision);
    let mut other = policy.clone();
    other.policy_id = "other".into();
    other.binding = Some(contracts::auto_rag::PolicyBinding::new(
        contracts::auto_rag::PolicyOwner::Operator,
    )?);
    worker.upsert_policy(&other)?;
    assert!(submit(&call, Effect::Delete).is_err());
    assert_eq!(worker.get_policy("other")?, Some(other.clone()));
    let prev_other = other.clone();
    other.target_table = "independent".into();
    other.binding = Some(prev_other.binding.as_ref().unwrap().next_revision()?);
    worker.replace_policy(&other, Some(&prev_other))?;
    let mut borrowed = job.clone();
    borrowed.owned = false;
    worker.compare_and_put_bucket_job(&job, &borrowed)?;
    assert!(submit(&call, Effect::Delete).is_err());
    assert_eq!(manifest()?, Some(indexed));
    assert_eq!(table()?, schema);
    worker.compare_and_put_bucket_job(&borrowed, &job)?;
    assert!(matches!(
        submit(&call, Effect::Delete)?,
        ServiceReply::Published(_)
    ));
    assert_eq!(worker.get_policy("other")?, Some(other));
    assert!(manifest()?.is_none());
    assert!(worker.get_policy(&current.policy_id)?.is_none());
    assert!(worker.get_bucket_job("orders")?.is_none());
    assert!(worker.get_bucket_creation_intent("orders")?.is_none());
    assert!(!worker.has_disabled_bucket_reservation(&current.policy_id)?);
    assert!(matches!(table(), Err(Error::NotFound)));
    // A successful receipt still requires the original live parent.
    let cat = catalog(&t)?;
    let principal = principal();
    let scope = scope(&principal);
    let drop_bucket = Intent {
        mutation: Mutation::Delete(PhysicalId(call.context.dependencies["bucket"].clone())),
        operation_id: canonical_json_digest(&"delete parent").unwrap(),
        ..intent()
    };
    cat.publish_bucket(
        Arc::new(t.clone()),
        &scope,
        &call.context.lease,
        &drop_bucket,
        &Fixture,
    )
    .unwrap();
    cat.retire_all_until_done(64)?;
    let successor = cat.create(ordinary())?;
    assert_ne!(
        successor.bucket_instance_id(),
        call.context.dependencies["bucket"]
    );
    assert!(submit(&call, Effect::Delete).is_err());
    assert_eq!(cat.bucket("orders")?, DatasetId(successor.dataset));
    assert_eq!(usage(&t), baseline);
    Ok(())
}

#[test]
fn auto_index_delete_cannot_cross_a_concurrent_ordinary_replacement() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let rpc = crate::table_runtime::AgentAutoRagRpc::new(t.clone());
    let runtime = rpc.authority_engine()?;
    let rag = runtime.auto_rag();
    let bytes = commit_index_intent(&t, false, true)?;
    let (e, wire::Effect::AutoIndex(req)) =
        serde_json::from_slice::<(wire::Evaluated, wire::Effect)>(&bytes).unwrap()
    else {
        panic!("expected update")
    };
    let cat = catalog(&t)?;
    let principal = principal();
    let scope = scope(&principal);
    let svc = StackPublicationService::new(t.clone());
    let mut c = e.context;
    let id = c.dependencies["bucket"].clone();
    let before = rag.get_bucket_auto_index("orders")?;
    c.action = wire::Action::Delete(id.clone());
    c.expected_revision = Some(before.revision);
    c.operation_id = "83".repeat(32);
    c.payload = model::ChunkId::from_bytes(b"").0;
    let i = Intent {
        address: ResourceAddr::new(ResourceKind::AutoIndex, "orders"),
        mutation: Mutation::Delete(PhysicalId(id)),
        operation_id: stack::engine::Digest(c.operation_id.clone()),
        digest: stack::engine::Digest(model::hex::encode(&c.intent_digest()?)),
        ..intent()
    };
    let planned = svc.bucket_owner(&cat).index_plan(&scope, &i, &c, None)?;
    let name = contracts::table::TableName::parse(&before.target_table)?;
    let prior = t.get_table_schema_by_name(&name)?;
    // Deterministic interleaving between planning and the actual owner vote.
    rag.delete_bucket_auto_index("orders")?;
    let replacement = rag.put_bucket_auto_index(&req)?;
    let successor = t.get_table_schema_by_name(&name)?;
    assert_ne!(prior.incarnation, successor.incarnation);
    assert_ne!(replacement.incarnation, before.incarnation);
    assert!(
        svc.publish(&scope, &c.lease, planned.descriptor()?, &planned)
            .is_err()
    );
    assert!(svc.lookup(&scope, &i).unwrap().is_none());
    assert!(planned.pending(None, 1)?.entries.is_empty());
    assert_eq!(rag.get_bucket_auto_index("orders")?, replacement);
    assert_eq!(t.get_table_schema_by_name(&name)?, successor);
    Ok(())
}

mod notification;
