use crate::containers::{Container, Create, Directory, Kind, bucket_creation_token};
use model::{DatasetId, Error, Result};
use parking_lot::{RwLock, RwLockWriteGuard};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type ListHook = Arc<dyn Fn(Kind) -> Result<()> + Send + Sync>;
type EnterHook = Arc<dyn Fn(DatasetId) -> Result<()> + Send + Sync>;

/// In-memory [`Directory`] fake for bucket/share catalog tests.
///
/// Defaults to mutable `create`/`delete` (idempotent delete) and permissive `enter`.
/// Callers opt into read-only mutations, strict delete/enter `NotFound` checks, or
/// per-operation fault hooks only where the test asserts those semantics.
#[derive(Default)]
pub struct MemCatalog {
    containers: RwLock<Vec<Container>>,
    read_only_mutations: bool,
    strict_delete: bool,
    strict_enter: bool,
    bucket_calls: AtomicUsize,
    share_calls: AtomicUsize,
    on_containers: Option<ListHook>,
    on_enter: Option<EnterHook>,
}

impl MemCatalog {
    pub fn new(containers: Vec<Container>) -> Self {
        Self {
            containers: RwLock::new(containers),
            ..Self::default()
        }
    }

    /// Catalog whose `create` and `delete` reject with [`Error::Unauthorized`].
    pub fn read_only(containers: Vec<Container>) -> Self {
        Self {
            read_only_mutations: true,
            ..Self::new(containers)
        }
    }

    /// Construct a [`Container`] with standard test defaults (`id == name`, `revision == 1`).
    pub fn container(kind: Kind, name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind,
            id: name.into(),
            name: name.into(),
            dataset,
            revision: 1,
            slot,
            read_only: false,
            creation_token: None,
        }
    }

    /// Seed mutable buckets with sequential dataset IDs (`10 + i`) and canonical creation tokens.
    pub fn buckets(names: &[&str]) -> Self {
        let list = names
            .iter()
            .enumerate()
            .map(|(i, n)| Container {
                creation_token: Some(bucket_creation_token(n, 1, 1)),
                ..Self::container(Kind::Bucket, n, 10 + i as u64, i as u32)
            })
            .collect();
        Self::new(list)
    }

    /// When enabled, `delete` matches `id` or `name` and returns [`Error::NotFound`] if absent.
    pub fn with_strict_delete(mut self, strict: bool) -> Self {
        self.strict_delete = strict;
        self
    }

    /// When enabled, `enter` returns [`Error::NotFound`] if no container owns `dataset`.
    pub fn with_strict_enter(mut self, strict: bool) -> Self {
        self.strict_enter = strict;
        self
    }

    pub fn on_containers(
        mut self,
        hook: impl Fn(Kind) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_containers = Some(Arc::new(hook));
        self
    }

    pub fn on_enter(
        mut self,
        hook: impl Fn(DatasetId) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_enter = Some(Arc::new(hook));
        self
    }

    pub fn containers_mut(&self) -> RwLockWriteGuard<'_, Vec<Container>> {
        self.containers.write()
    }

    pub fn calls(&self) -> (usize, usize) {
        (
            self.bucket_calls.load(Ordering::Acquire),
            self.share_calls.load(Ordering::Acquire),
        )
    }

    pub fn list_calls(&self) -> usize {
        let (b, s) = self.calls();
        b + s
    }
}

impl Directory for MemCatalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        match kind {
            Kind::Bucket => {
                self.bucket_calls.fetch_add(1, Ordering::AcqRel);
            }
            Kind::Share => {
                self.share_calls.fetch_add(1, Ordering::AcqRel);
            }
        }
        if let Some(hook) = &self.on_containers {
            hook(kind)?;
        }
        Ok(self
            .containers
            .read()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }

    fn create(&self, r: Create) -> Result<Container> {
        if self.read_only_mutations {
            return Err(Error::Unauthorized);
        }
        let mut g = self.containers.write();
        let c = Container {
            kind: r.kind,
            id: r.name.clone(),
            name: r.name,
            dataset: 100 + g.len() as u64,
            revision: 1,
            slot: g.len() as u32 + 1,
            read_only: r.read_only,
            creation_token: r.creation_token,
        };
        g.push(c.clone());
        Ok(c)
    }

    fn delete(&self, kind: Kind, name: &str, _: u64) -> Result<()> {
        if self.read_only_mutations {
            return Err(Error::Unauthorized);
        }
        let mut g = self.containers.write();
        let before = g.len();
        g.retain(|c| !(c.kind == kind && (c.id == name || c.name == name)));
        if self.strict_delete && g.len() == before {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if let Some(hook) = &self.on_enter {
            hook(dataset)?;
        }
        if self.strict_enter
            && !self
                .containers
                .read()
                .iter()
                .any(|c| c.dataset == dataset.0)
        {
            return Err(Error::NotFound);
        }
        Ok(Box::new(()))
    }
}
