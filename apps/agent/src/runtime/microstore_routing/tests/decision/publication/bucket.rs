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
            "test-token".into(),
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
    if p.descriptor.intent.address.kind == ResourceKind::BucketPolicy && !cat.is_follower() {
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
        assert!(visible_owner(self.tables).is_err());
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
