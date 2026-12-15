//! Shared test fixtures for stack transports.
use super::*;
pub use stack::test_support::{fake, property};

impl stack::test_support::TestAuthority for StackRegistryClient {
    fn with_lease<T>(&self, t: &StackTarget, l: &Lease, effect: impl FnOnce() -> T) -> Result<T> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.check_lease(t, l))
        })?;
        Ok(effect())
    }
}

pub fn addr(i: usize) -> ResourceAddr {
    ResourceAddr::new(ResourceKind::Table, format!("table-{i}"))
}
pub fn item(id: impl Into<PhysicalId>) -> InventoryItem {
    let id = id.into();
    InventoryItem {
        context: Default::default(),
        adopted: false,
        id: id.clone(),
        physical: id.0.into(),
        digest: "d".into(),
        deletion: DeletionPolicy::Delete,
        deps: vec![],
        bindings: vec![],
    }
}
pub fn publish(i: usize, id: impl Into<PhysicalId>) -> JournalEntry {
    let v = item(id);
    JournalEntry::Committed {
        context: Default::default(),
        adopted: false,
        addr: addr(i),
        id: v.id,
        digest: v.digest,
        physical: v.physical,
        deletion: v.deletion,
        deps: v.deps,
        bindings: v.bindings,
    }
}
pub fn replace(i: usize) -> JournalEntry {
    JournalEntry::ReplacementCreated {
        addr: addr(i),
        item: item(format!("new{i}")),
        old: item(format!("old{i}")),
    }
}

pub async fn lifecycle(s: &impl StackStatePort) -> Result<()> {
    let ttl = Duration::from_secs(30);
    let a = StackTarget::new("suite", "a", "main");
    let b = StackTarget::new("suite", "b", "main");
    let l = s.acquire_lease(&a, "a", LeaseIntent::Apply, ttl).await?;
    assert!(matches!(
        s.acquire_lease(&a, "other", LeaseIntent::Apply, ttl).await,
        Err(StateError::StackBusy { .. })
    ));
    let l = s.renew_lease(&a, &l, ttl).await?;
    s.check_lease(&a, &l).await?;
    let other = s.acquire_lease(&b, "b", LeaseIntent::Apply, ttl).await?;
    s.journal(&a, &l, publish(0, "old0")).await?;
    s.journal(&a, &l, replace(0)).await?;
    for id in ["new0", "old0"] {
        assert!(matches!(
            s.journal(&b, &other, publish(1, id)).await,
            Err(StateError::OwnedByOther { .. })
        ));
        assert_eq!(s.load(&b).await?, DeploymentRecord::default());
    }
    s.journal(
        &a,
        &l,
        JournalEntry::Retired {
            addr: addr(0),
            id: "old0".into(),
        },
    )
    .await?;
    s.journal(&b, &other, publish(1, "old0")).await?;
    assert!(matches!(
        s.journal(&b, &other, publish(1, "new0")).await,
        Err(StateError::OwnedByOther { .. })
    ));
    let digest = Digest::from("spec");
    assert!(matches!(
        s.commit(&a, &l, 2, &digest).await,
        Err(StateError::GenerationConflict { .. })
    ));
    let record = s.commit(&a, &l, 1, &digest).await?;
    assert_eq!(record.inventory()[&addr(0)].id.as_str(), "new0");
    assert_eq!(record.generation, 1);
    s.release_lease(&a, &l).await?;
    s.release_lease(&b, &other).await?;
    Ok(())
}

#[async_trait]
pub trait BatchStore: StackStatePort {
    async fn submit(&self, t: &StackTarget, l: &Lease, entries: Vec<JournalEntry>) -> Result<()>;
}
#[async_trait]
impl BatchStore for StackRegistryClient {
    async fn submit(&self, t: &StackTarget, l: &Lease, entries: Vec<JournalEntry>) -> Result<()> {
        self.journal_many(t, l, entries).await
    }
}

/// The observer drains successful Journal call lengths from the fixture.
pub async fn packing(s: &impl BatchStore, mut drain: impl FnMut() -> Vec<usize>) -> Result<()> {
    for n in [24, 25, 48, 49] {
        packing_case(s, &mut drain, n).await?;
    }
    Ok(())
}

/// Each case owns its account and therefore may require a different signer.
pub async fn packing_case(
    s: &impl BatchStore,
    mut drain: impl FnMut() -> Vec<usize>,
    n: usize,
) -> Result<()> {
    let lengths = (0..n)
        .step_by(24)
        .map(|start| (n - start).min(24))
        .collect::<Vec<_>>();
    let t = StackTarget::new(format!("packing-{n}"), "shop", "main");
    let l = s
        .acquire_lease(&t, "batch", LeaseIntent::Apply, Duration::from_secs(30))
        .await?;
    s.submit(
        &t,
        &l,
        (0..n).map(|i| publish(i, format!("old{i}"))).collect(),
    )
    .await?;
    drain();
    s.submit(&t, &l, (0..n).map(replace).collect()).await?;
    assert_eq!(drain(), lengths);
    let r = s.load(&t).await?;
    assert_eq!(r.retiring().len(), n);
    assert_eq!(r.inventory().len(), n);
    s.submit(&t, &l, (0..120).map(|_| publish(0, "new0")).collect())
        .await?;
    assert_eq!(drain(), vec![120]);
    s.release_lease(&t, &l).await?;
    Ok(())
}
